#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""Worker Run Store."""

import threading
import time
import uuid
from enum import Enum

from pydantic import BaseModel, Field


class RunStatus(str, Enum):
    """Run status enumeration."""

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Run(BaseModel):
    """Model for a single run execution."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    policy_id: str
    status: RunStatus
    reason: str = ""
    entity_count: int = 0
    metadata: dict[str, str] = Field(default_factory=dict)
    created_at: int = Field(default_factory=time.time_ns)
    updated_at: int = Field(default_factory=time.time_ns)


class PolicyStatus(BaseModel):
    """A policy and its recent runs, as reported by /api/v1/status."""

    name: str
    status: str  # Derived from the policy's runs
    runs: list[Run]


class StatusResponse(BaseModel):
    """Body of /api/v1/status. Matches the agent's backend.StatusResponse."""

    version: str
    up_time_seconds: int
    policies: list[PolicyStatus]


# Maximum number of runs to keep per policy
MAX_RUNS_PER_POLICY = 5


class RunStore:
    """
    Thread-safe store for managing policy run history.

    Tracks up to MAX_RUNS_PER_POLICY runs per policy.
    Uses a dictionary: policy_name -> list of runs.
    """

    def __init__(self):
        """Initialize the RunStore with thread-safe storage."""
        self._lock = threading.RLock()
        self._runs: dict[str, list[Run]] = {}

    def _copy_run(self, run: Run) -> Run:
        """
        Create deep copy of run to prevent race conditions.

        Args:
        ----
            run: Run object to copy.

        Returns:
        -------
            Run: Deep copy of the run.

        """
        return run.model_copy(deep=True)

    def create_run(
        self, policy_name: str, metadata: dict[str, str] | None = None
    ) -> Run:
        """
        Create a new run for the given policy.

        Args:
        ----
            policy_name: Name of the policy.
            metadata: Optional metadata to attach to the run (e.g., app_name, app_version).

        Returns:
        -------
            Run: The created Run object (deep copy).

        """
        with self._lock:
            # Create run with running status
            run = Run(
                policy_id=policy_name,
                status=RunStatus.RUNNING,
                metadata=metadata or {},
            )

            # Initialize list if needed
            if policy_name not in self._runs:
                self._runs[policy_name] = []

            # Add run to the policy's run list
            runs = self._runs[policy_name]
            runs.append(run)

            # Keep only the last MAX_RUNS_PER_POLICY runs
            if len(runs) > MAX_RUNS_PER_POLICY:
                runs[:] = runs[-MAX_RUNS_PER_POLICY:]

            return self._copy_run(run)

    def update_run(
        self,
        policy_name: str,
        run_id: str,
        status: RunStatus,
        error: Exception | None,
        entity_count: int,
    ) -> None:
        """
        Update an existing run's status.

        Args:
        ----
            policy_name: Name of the policy.
            run_id: Run ID to update.
            status: New status.
            error: Error if failed, None otherwise.
            entity_count: Number of entities discovered.

        """
        with self._lock:
            if policy_name not in self._runs:
                return

            runs = self._runs[policy_name]
            for run in runs:
                if run.id == run_id:
                    run.status = status
                    run.entity_count = entity_count
                    run.updated_at = time.time_ns()

                    run.reason = _failure_text(error) if error else ""
                    return

    def drop_policy(self, policy_name: str) -> None:
        """
        Forget every run of a policy.

        Args:
        ----
            policy_name: Name of the policy.

        """
        with self._lock:
            self._runs.pop(policy_name, None)

    def get_runs_for_policy(self, policy_name: str) -> list[Run]:
        """
        Get all runs for a specific policy.

        Args:
        ----
            policy_name: Name of the policy.

        Returns:
        -------
            List[Run]: List of runs sorted by created_at descending (deep copies).

        """
        with self._lock:
            if policy_name not in self._runs:
                return []

            return _newest_first(self._copy_run(run) for run in self._runs[policy_name])

    def get_all_policies_with_runs(self) -> dict[str, list[Run]]:
        """
        Get all policies with their runs.

        Returns
        -------
            Dict[str, List[Run]]: Dict mapping policy name to list of runs (deep copies).

        """
        with self._lock:
            result = {}

            for policy_name, runs in self._runs.items():
                result[policy_name] = _newest_first(self._copy_run(run) for run in runs)

            return result


def _newest_first(runs) -> list[Run]:
    """
    Sort runs newest first.

    Runs are stored oldest first, and two runs can share a created_at when the
    clock is coarse, so ties fall back to storage order to list the later one first.
    """
    ordered = sorted(enumerate(runs), key=lambda pair: (pair[1].created_at, pair[0]), reverse=True)
    return [run for _, run in ordered]


def _failure_text(error: Exception) -> str:
    """
    Return the text stored as a failed run's reason.

    An exception raised without a message would otherwise leave the reason
    empty, so fall back to the exception's class name.
    """
    return str(error) or type(error).__name__
