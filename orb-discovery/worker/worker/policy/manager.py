#!/usr/bin/env python
# Copyright 2025 NetBox Labs Inc
"""Orb Worker Policy Manager."""

import logging
import os

import yaml

from worker.models import DiodeConfig, Policy, PolicyRequest
from worker.policy.run import PolicyStatus, Run, RunStatus, RunStore
from worker.policy.runner import PolicyRunner

logger = logging.getLogger(__name__)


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
            # failure shows in run history, not only in the apply error.
            self._record_setup_failure(name, policy, exc)
            raise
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
        Delete the policy by name, together with its runs.

        Args:
        ----
            name: Policy name.

        """
        # Runs recorded for a policy that failed to set up have no runner, so
        # drop runs before the existence check.
        self.run_store.drop_policy(name)
        if not self.policy_exists(name):
            raise ValueError(f"policy '{name}' not found")
        self.runners[name].stop()
        del self.runners[name]

    def stop(self):
        """Stop all running policies."""
        for name, runner in self.runners.items():
            logger.info(f"Stopping policy '{name}'")
            runner.stop()
        self.runners = {}

    def get_policy_statuses(self) -> list[PolicyStatus]:
        """
        Return every policy that has a runner or recorded runs, with its runs.

        Returns
        -------
            list[PolicyStatus]: One entry per policy, runs newest first.

        """
        all_runs = self.run_store.get_all_policies_with_runs()
        statuses = []
        for name, runner in self.runners.items():
            runs = all_runs.pop(name, [])
            statuses.append(
                PolicyStatus(
                    name=name,
                    status=_policy_status(runs, runner.status.value),
                    runs=runs,
                )
            )
        # Policies that failed to set up have runs but no runner.
        for name, runs in all_runs.items():
            if runs:
                statuses.append(
                    PolicyStatus(
                        name=name,
                        status=_policy_status(runs, RunStatus.FAILED.value),
                        runs=runs,
                    )
                )
        return statuses

    def _record_setup_failure(self, name: str, policy: Policy, error: Exception):
        """Record a failed run for a policy whose runner could not be set up."""
        run = self.run_store.create_run(
            policy_name=name, metadata={"package": policy.config.package}
        )
        self.run_store.update_run(
            policy_name=name,
            run_id=run.id,
            status=RunStatus.FAILED,
            error=error,
            entity_count=0,
        )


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
