#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""NetBox Labs - Policy Manager run history tests (real runner and run store)."""

from unittest.mock import MagicMock, patch

import pytest
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger

from worker.backend import Backend
from worker.exceptions import IngestRejected
from worker.models import Config, DiodeConfig, Metadata, Policy
from worker.policy.manager import REMOVED_RUNS_GRACE_SECONDS, PolicyManager
from worker.policy.run import RunStatus


class TestPolicyRunHistory:
    """Runs recorded by real PolicyRunners, as get_policy_statuses reports them."""

    @pytest.mark.parametrize(
        ("schedule", "trigger_type"),
        [(None, DateTrigger), ("0 * * * *", CronTrigger)],
        ids=["run-once", "scheduled"],
    )
    def test_successful_run_is_recorded(self, manager, backend_class, schedule, trigger_type):
        """A run that ingests entities is reported as completed with its entity count."""
        backend_class.entities = ["e1", "e2", "e3"]
        manager.start_policy("p1", _policy(schedule))
        job = _only_job(manager, "p1")
        assert isinstance(job.trigger, trigger_type)

        _fire(job)

        [status] = manager.get_policy_statuses()
        assert status.name == "p1"
        assert status.status == "completed"
        [run] = status.runs
        assert run.status == RunStatus.COMPLETED
        assert run.entity_count == 3
        assert run.reason == ""
        assert run.created_at <= run.updated_at
        assert run.metadata == {
            "name": "fake_backend",
            "app_name": "fake_app",
            "app_version": "1.2.3",
        }

    def test_scheduled_policy_keeps_each_run_newest_first(self, manager, backend_class):
        """Every firing of a scheduled policy adds a run; the newest is listed first."""
        manager.start_policy("p1", _policy("0 * * * *"))
        job = _only_job(manager, "p1")

        backend_class.entities = ["e1"]
        _fire(job)
        backend_class.error = RuntimeError("API returned 500")
        with pytest.raises(RuntimeError):
            _fire(job)

        [status] = manager.get_policy_statuses()
        assert status.status == "failed"
        assert [r.status for r in status.runs] == [RunStatus.FAILED, RunStatus.COMPLETED]
        assert status.runs[0].reason == "API returned 500"

    def test_ingest_failure_records_a_failed_run(self, manager, backend_class, diode_client):
        """A run whose entities Diode rejects is failed, keeping the produced entity count."""
        backend_class.entities = ["e1", "e2"]
        diode_client.ingest.return_value = MagicMock(errors=["bad entity"])
        manager.start_policy("p1", _policy(None))

        with pytest.raises(IngestRejected):
            _fire(_only_job(manager, "p1"))

        [run] = manager.get_policy_statuses()[0].runs
        assert run.status == RunStatus.FAILED
        assert "bad entity" in run.reason
        assert run.entity_count == 2

    def test_integration_that_fails_to_import_records_a_failed_run(self, manager):
        """A package that cannot be imported is reported as a failed policy with the error."""
        error = ModuleNotFoundError("No module named 'nbl_missing'")
        with patch("worker.policy.runner.load_class", side_effect=error):
            with pytest.raises(ModuleNotFoundError):
                manager.start_policy("p1", _policy(None, package="nbl_missing"))

        assert not manager.policy_exists("p1")
        [status] = manager.get_policy_statuses()
        assert status.name == "p1"
        assert status.status == "failed"
        [run] = status.runs
        assert run.status == RunStatus.FAILED
        assert run.reason == "No module named 'nbl_missing'"
        assert run.metadata == {"package": "nbl_missing"}

    def test_policy_with_no_runs_yet_reports_the_runner_status(self, manager, backend_class):
        """A scheduled policy that has not fired yet is listed with no runs."""
        manager.start_policy("p1", _policy("0 * * * *"))

        [status] = manager.get_policy_statuses()
        assert status.status == "running"
        assert status.runs == []

    def test_policy_with_a_run_in_progress_is_running(self, manager, backend_class):
        """A run that has started but not finished keeps the policy running."""
        manager.start_policy("p1", _policy("0 * * * *"))
        _fire(_only_job(manager, "p1"))
        manager.run_store.create_run("p1")

        [status] = manager.get_policy_statuses()
        assert status.status == "running"
        assert [r.status for r in status.runs] == [RunStatus.RUNNING, RunStatus.COMPLETED]

    def test_deleted_policy_is_no_longer_listed(self, manager, backend_class):
        """A removed policy, including one that failed to set up, drops out of status."""
        manager.start_policy("p1", _policy(None))
        _fire(_only_job(manager, "p1"))
        with patch("worker.policy.runner.load_class", side_effect=ImportError("boom")):
            with pytest.raises(ImportError):
                manager.start_policy("p2", _policy(None))

        manager.delete_policy("p1")
        with pytest.raises(ValueError, match="not found"):
            manager.delete_policy("p2")
        assert manager.get_policy_statuses() == []

    def test_replaced_policy_keeps_its_runs(self, manager, backend_class):
        """The agent updates a policy by deleting and re-adding it; its history survives."""
        now = [1000.0]
        manager._clock = lambda: now[0]
        manager.start_policy("p1", _policy("0 * * * *"))
        _fire(_only_job(manager, "p1"))
        in_flight = manager.run_store.create_run("p1")

        manager.delete_policy("p1")
        manager.get_policy_statuses()  # the agent polls between the delete and the re-add
        manager.start_policy("p1", _policy("0 * * * *"))
        manager.run_store.update_run("p1", in_flight.id, RunStatus.COMPLETED, None, 3)
        manager.get_policy_statuses()
        now[0] += REMOVED_RUNS_GRACE_SECONDS

        [status] = manager.get_policy_statuses()
        assert [r.status for r in status.runs] == [RunStatus.COMPLETED, RunStatus.COMPLETED]
        assert status.runs[0].entity_count == 3

    def test_removed_policy_runs_are_forgotten_after_the_grace_period(self, manager, backend_class):
        """Runs of a removed policy go once none is running and the grace period has passed."""
        now = [1000.0]
        manager._clock = lambda: now[0]
        manager.start_policy("p1", _policy("0 * * * *"))
        in_flight = manager.run_store.create_run("p1")
        manager.delete_policy("p1")

        manager.get_policy_statuses()
        now[0] += REMOVED_RUNS_GRACE_SECONDS
        manager.get_policy_statuses()
        assert manager.run_store.get_runs_for_policy("p1") != []  # still running

        manager.run_store.update_run("p1", in_flight.id, RunStatus.COMPLETED, None, 0)
        manager.get_policy_statuses()
        assert manager.run_store.get_runs_for_policy("p1") == []


class TestPolicyLoadFailureRuns:
    """A policy that fails to load gets one failed run per attempt to run it, not per re-send."""

    @pytest.mark.parametrize("polls_between", [False, True], ids=["no-poll", "agent-polls"])
    def test_identical_resend_after_a_load_failure_adds_no_run(self, manager, polls_between):
        """The agent re-sends a failed policy (delete, then add) when it applies others."""
        policy = _policy("0 0 1 1 *", package="nbl_missing")
        with _import_fails():
            _start_failing(manager, "p1", policy)
            for _ in range(3):
                with pytest.raises(ValueError, match="not found"):
                    manager.delete_policy("p1")
                if polls_between:
                    manager.get_policy_statuses()
                _start_failing(manager, "p1", _policy("0 0 1 1 *", package="nbl_missing"))

        [status] = manager.get_policy_statuses()
        assert status.status == "failed"
        [run] = status.runs
        assert run.status == RunStatus.FAILED

    def test_identical_resend_without_a_delete_adds_no_run(self, manager):
        """A second add of the same failed policy, with no delete first, is a retry too."""
        with _import_fails():
            _start_failing(manager, "p1", _policy(None, package="nbl_missing"))
            _start_failing(manager, "p1", _policy(None, package="nbl_missing"))

        [status] = manager.get_policy_statuses()
        assert len(status.runs) == 1

    @pytest.mark.parametrize(
        ("config", "scope"),
        [
            ({"package": "nbl_missing", "schedule": "0 0 2 1 *"}, {}),
            ({"package": "nbl_other", "schedule": "0 0 1 1 *"}, {}),
            ({"package": "nbl_missing", "schedule": "0 0 1 1 *"}, {"site": "a"}),
        ],
        ids=["schedule", "package", "scope"],
    )
    def test_changed_policy_that_fails_adds_a_run(self, manager, config, scope):
        """A new version of the policy is a new attempt, so its failure is a new run."""
        changed = Policy(config=Config(**config), scope=scope)
        with _import_fails():
            _start_failing(manager, "p1", _policy("0 0 1 1 *", package="nbl_missing"))
            with pytest.raises(ValueError, match="not found"):
                manager.delete_policy("p1")
            _start_failing(manager, "p1", changed)

        [status] = manager.get_policy_statuses()
        assert [r.status for r in status.runs] == [RunStatus.FAILED, RunStatus.FAILED]

    def test_manual_run_of_a_failing_policy_adds_a_run(self, manager):
        """A manual run reaches the worker as its own policy, so it gets its own failed run."""
        with _import_fails():
            _start_failing(manager, "job", _policy("0 0 1 1 *", package="nbl_missing"))
            _start_failing(manager, "job-manual-1", _policy(None, package="nbl_missing"))

        runs = {s.name: s.runs for s in manager.get_policy_statuses()}
        assert len(runs["job"]) == 1
        assert len(runs["job-manual-1"]) == 1

    def test_policy_that_loads_on_retry_records_one_run_per_firing(self, manager, backend_class):
        """Once the integration loads, each scheduled run is a run, as for any policy."""
        policy = _policy("0 * * * *")
        with _import_fails():
            _start_failing(manager, "p1", policy)
        with pytest.raises(ValueError, match="not found"):
            manager.delete_policy("p1")

        manager.start_policy("p1", policy)
        job = _only_job(manager, "p1")
        _fire(job)
        _fire(job)

        [status] = manager.get_policy_statuses()
        assert status.status == "completed"
        assert [r.status for r in status.runs] == [
            RunStatus.COMPLETED,
            RunStatus.COMPLETED,
            RunStatus.FAILED,
        ]

    def test_failure_after_the_policy_loaded_adds_a_run(self, manager, backend_class):
        """A policy that loaded and then fails to load again has made a new attempt."""
        policy = _policy("0 * * * *")
        with _import_fails():
            _start_failing(manager, "p1", policy)
        with pytest.raises(ValueError, match="not found"):
            manager.delete_policy("p1")
        manager.start_policy("p1", policy)
        manager.delete_policy("p1")
        with _import_fails():
            _start_failing(manager, "p1", policy)

        [status] = manager.get_policy_statuses()
        assert [r.status for r in status.runs] == [RunStatus.FAILED, RunStatus.FAILED]

    def test_resend_adds_no_run_when_a_status_poll_overlaps_the_delete(self, manager):
        """A delete that lands in the middle of a status poll does not lose the failure."""
        policy = _policy("0 0 1 1 *", package="nbl_missing")
        read_runs = manager.run_store.get_all_policies_with_runs

        def delete_then_read_runs() -> dict:
            # The poll has already listed p1 as failed; the agent's delete lands now.
            with pytest.raises(ValueError, match="not found"):
                manager.delete_policy("p1")
            return read_runs()

        with _import_fails():
            _start_failing(manager, "p1", policy)
            with patch.object(manager.run_store, "get_all_policies_with_runs", side_effect=delete_then_read_runs):
                manager.get_policy_statuses()
            _start_failing(manager, "p1", policy)

        [status] = manager.get_policy_statuses()
        assert len(status.runs) == 1

    def test_same_policy_added_after_its_runs_are_forgotten_adds_a_run(self, manager):
        """Once a removed policy's runs are gone, adding it again is a fresh start."""
        now = [1000.0]
        manager._clock = lambda: now[0]
        policy = _policy(None, package="nbl_missing")
        with _import_fails():
            _start_failing(manager, "p1", policy)
            with pytest.raises(ValueError, match="not found"):
                manager.delete_policy("p1")
            manager.get_policy_statuses()
            now[0] += REMOVED_RUNS_GRACE_SECONDS
            manager.get_policy_statuses()
            assert manager.run_store.get_runs_for_policy("p1") == []

            _start_failing(manager, "p1", policy)

        [status] = manager.get_policy_statuses()
        assert len(status.runs) == 1


@pytest.fixture
def diode_client():
    """Patch the dry-run Diode client the runner builds; yields its instance."""
    with patch("worker.policy.runner.DiodeDryRunClient") as client_class:
        client = client_class.return_value
        client.ingest.return_value = MagicMock(errors=[])
        yield client


@pytest.fixture
def manager(diode_client):
    """A real PolicyManager set up for dry run; stops its runners afterwards."""
    manager = PolicyManager()
    manager.setup(DiodeConfig(dry_run=True, dry_run_output_dir="/tmp/unused"))
    yield manager
    manager.stop()


@pytest.fixture
def backend_class():
    """Patch load_class to a modern Backend whose output each test sets."""

    class _FakeBackend(Backend):
        entities: list = []
        error: Exception | None = None

        @classmethod
        def describe(cls) -> Metadata:
            return Metadata(name="fake_backend", app_name="fake_app", app_version="1.2.3")

        def run(self, policy_name, policy, **kwargs):
            if type(self).error is not None:
                raise type(self).error
            return list(type(self).entities)

    # The fake entities are plain strings, so skip the steps that need protobufs.
    with (
        patch("worker.policy.runner.load_class", return_value=_FakeBackend),
        patch("worker.policy.runner.apply_run_id_to_entities"),
        patch("worker.policy.runner.iter_message_chunks", side_effect=lambda e: [list(e)]),
    ):
        yield _FakeBackend


def _policy(schedule: str | None, package: str = "nbl_fake") -> Policy:
    """Build a policy for ``package`` with an optional cron schedule."""
    config = Config(package=package) if schedule is None else Config(package=package, schedule=schedule)
    return Policy(config=config, scope={})


def _import_fails():
    """Make every policy's integration fail to import while the context is open."""
    error = ModuleNotFoundError("No module named 'nbl_missing'")
    return patch("worker.policy.runner.load_class", side_effect=error)


def _start_failing(manager: PolicyManager, name: str, policy: Policy) -> None:
    """Start a policy whose integration fails to load; the error is re-raised."""
    with pytest.raises(ModuleNotFoundError):
        manager.start_policy(name, policy)


def _only_job(manager: PolicyManager, name: str):
    """Return the single scheduler job of a policy's runner."""
    [job] = manager.runners[name].scheduler.get_jobs()
    return job


def _fire(job) -> None:
    """Run a scheduler job now, in this thread, as the scheduler would."""
    job.func(*job.args, **job.kwargs)
