#!/usr/bin/env python
# Copyright 2025 NetBox Labs Inc
"""Orb Worker Policy Manager."""

import hashlib
import json
import logging
import os
import threading
import time

import yaml

from worker.models import DiodeConfig, Policy, PolicyRequest
from worker.policy.run import PolicyStatus, Run, RunStatus, RunStore
from worker.policy.runner import PolicyRunner

logger = logging.getLogger(__name__)

# How long runs of a removed policy are kept once none of them is running. The
# agent updates a policy by removing it and adding it again, so the runs must
# outlive the removal for the new copy to keep its history.
REMOVED_RUNS_GRACE_SECONDS = 300


def resolve_env_vars(config):
    """
    Recursively resolve environment variables in the configuration.

    Args:
    ----
        config (dict): The configuration dictionary.

    Returns:
    -------
        dict: The configuration dictionary with environment variables resolved.

    """
    if isinstance(config, dict):
        return {k: resolve_env_vars(v) for k, v in config.items()}
    if isinstance(config, list):
        return [resolve_env_vars(i) for i in config]
    if isinstance(config, str) and config.startswith("${") and config.endswith("}"):
        env_var = config[2:-1]
        return os.getenv(env_var, config)
    return config


class PolicyManager:
    """Policy Manager class."""

    def __init__(self):
        """Initialize the PolicyManager instance with an empty list of policies."""
        self.runners = dict[str, PolicyRunner]()
        self.config = None
        self.loaded_modules = set()
        self.run_store = RunStore()
        # Status requests and policy changes run on different threads, so the
        # runners and the sets below are only read or changed under this lock.
        self._lock = threading.RLock()
        self._setup_failed: set[str] = set()
        # The policy content (as a hash) each name last failed to set up with.
        # The agent sends a policy that is not running again whenever it
        # applies other policies; a retry of the same content that fails again
        # is not a new run, so it adds none. Kept across a delete, because the
        # agent re-sends a policy by deleting it and adding it again.
        self._failed_setup_content: dict[str, str] = {}
        self._removed_since: dict[str, float] = {}
        self._clock = time.monotonic

    def get_loaded_modules(self):
        """Return the loaded modules."""
        return self.loaded_modules

    def setup(self, config: DiodeConfig):
        """
        Set up the Policy Manager.

        Args:
        ----
            config(DiodeConfig): The Diode configuration.

        """
        self.config = config

    def start_policy(self, name: str, policy: Policy):
        """
        Start the policy for the given configuration.

        Args:
        ----
            name: Policy name
            policy: Policy configuration

        """
        if self.policy_exists(name):
            raise ValueError(f"policy '{name}' already exists")

        runner = PolicyRunner()
        try:
            runner.setup(name, self.config, policy, self.run_store)
        except Exception as exc:
            # The integration never got to run (it failed to import, or its
            # describe() or constructor raised). Record a failed run so the
            # failure shows in run history, not only in the apply error, but
            # only once for the same policy content: a re-send of a policy
            # that already failed to load is a retry, not a new run.
            content = _policy_content(policy)
            with self._lock:
                self._setup_failed.add(name)
                retry = self._failed_setup_content.get(name) == content
                self._failed_setup_content[name] = content
            if retry:
                logger.info(f"Policy '{name}' failed to load again; no new run recorded")
            else:
                self._record_setup_failure(name, policy, exc)
            raise
        with self._lock:
            self._setup_failed.discard(name)
            self._failed_setup_content.pop(name, None)
            self.loaded_modules.add(policy.config.package)
            self.runners[name] = runner

    def parse_policy(self, config_data: bytes) -> PolicyRequest:
        """
        Parse the YAML configuration data into a Policy object.

        Args:
        ----
            config_data (str): The YAML configuration data as a string.

        Returns:
        -------
            Config: The configuration object.

        """
        config = yaml.safe_load(config_data)
        config = resolve_env_vars(config)
        return PolicyRequest(**config)

    def policy_exists(self, name: str) -> bool:
        """
        Check if the policy exists.

        Args:
        ----
            name: Policy name

        Returns:
        -------
            bool: True if the policy exists, False otherwise

        """
        return name in self.runners

    def delete_policy(self, name: str):
        """
        Delete the policy by name.

        Its runs are kept for a while (see REMOVED_RUNS_GRACE_SECONDS): a policy
        added again under the same name keeps its history, and a run still in
        progress can record how it ended. Status no longer lists the policy.

        Args:
        ----
            name: Policy name.

        """
        with self._lock:
            # A policy that failed to set up has no runner, but stop listing it.
            self._setup_failed.discard(name)
            runner = self.runners.pop(name, None)
        if runner is None:
            raise ValueError(f"policy '{name}' not found")
        runner.stop()

    def stop(self):
        """Stop all running policies."""
        with self._lock:
            runners, self.runners = self.runners, {}
        for name, runner in runners.items():
            logger.info(f"Stopping policy '{name}'")
            runner.stop()

    def get_policy_statuses(self) -> list[PolicyStatus]:
        """
        Return every policy that has a runner or failed to set up, with its runs.

        Returns
        -------
            list[PolicyStatus]: One entry per policy, runs newest first.

        """
        with self._lock:
            runners = dict(self.runners)
            setup_failed = set(self._setup_failed)
        all_runs = self.run_store.get_all_policies_with_runs()
        statuses = []
        for name, runner in runners.items():
            runs = all_runs.pop(name, [])
            statuses.append(
                PolicyStatus(
                    name=name,
                    status=_policy_status(runs, runner.status.value),
                    runs=runs,
                )
            )
        # Policies that failed to set up have runs but no runner.
        for name in setup_failed:
            runs = all_runs.pop(name, [])
            if runs:
                statuses.append(
                    PolicyStatus(
                        name=name,
                        status=_policy_status(runs, RunStatus.FAILED.value),
                        runs=runs,
                    )
                )
        # What is left belongs to removed policies.
        self._forget_removed_runs(all_runs)
        return statuses

    def _forget_removed_runs(self, removed: dict[str, list[Run]]) -> None:
        """
        Drop the runs of removed policies once they are no longer needed.

        A removed policy's runs go once none of them is running and the policy
        has been gone for REMOVED_RUNS_GRACE_SECONDS. Runs a late job records
        after that are dropped the same way.
        """
        now = self._clock()
        with self._lock:
            for name in list(self._removed_since):
                if name not in removed:
                    del self._removed_since[name]
            for name in list(self._failed_setup_content):
                # Forget a removed policy's failure only once its runs are
                # gone. The run store is asked directly: ``removed`` was read
                # before this lock was taken, so a delete that landed since
                # leaves a policy with runs out of it.
                if name not in self._setup_failed and not self.run_store.get_runs_for_policy(name):
                    del self._failed_setup_content[name]
            for name, runs in removed.items():
                if name in self.runners or name in self._setup_failed:
                    continue  # added again since the runs were read
                since = self._removed_since.setdefault(name, now)
                still_running = any(run.status == RunStatus.RUNNING for run in runs)
                if not still_running and now - since >= REMOVED_RUNS_GRACE_SECONDS:
                    self.run_store.drop_policy(name)
                    del self._removed_since[name]
                    self._failed_setup_content.pop(name, None)

    def _record_setup_failure(self, name: str, policy: Policy, error: Exception) -> None:
        """Record a failed run for a policy whose runner could not be set up."""
        run = self.run_store.create_run(policy_name=name, metadata={"package": policy.config.package})
        self.run_store.update_run(
            policy_name=name,
            run_id=run.id,
            status=RunStatus.FAILED,
            error=error,
            entity_count=0,
        )


def _policy_content(policy: Policy) -> str:
    """
    Return a hash of the policy's content, to tell a re-send from a change.

    A hash rather than the content itself, so the worker does not keep a
    second copy of the policy's credentials.
    """
    data = json.dumps(policy.model_dump(mode="json"), sort_keys=True, default=str)
    return hashlib.sha256(data.encode()).hexdigest()


def _policy_status(runs: list[Run], default: str) -> str:
    """
    Derive a policy's status from its runs, newest first.

    "running" while any run is in progress, otherwise the latest run's status,
    or ``default`` before the first run.
    """
    if any(run.status == RunStatus.RUNNING for run in runs):
        return RunStatus.RUNNING.value
    if runs:
        return runs[0].status.value
    return default
