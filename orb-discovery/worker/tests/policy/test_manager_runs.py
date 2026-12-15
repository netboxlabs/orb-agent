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
from worker.policy.manager import PolicyManager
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

    def test_integration_that_raises_records_a_failed_run(self, manager, backend_class):
        """An integration whose run() raises is reported as a failed run with the error text."""
        backend_class.error = KeyError("site")
        manager.start_policy("p1", _policy(None))

        with pytest.raises(KeyError):
            _fire(_only_job(manager, "p1"))

        [status] = manager.get_policy_statuses()
        assert status.status == "failed"
        [run] = status.runs
        assert run.status == RunStatus.FAILED
        assert run.reason == "'site'"
        assert run.entity_count == 0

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

    def test_deleting_a_policy_drops_its_runs(self, manager, backend_class):
        """A removed policy no longer appears, and a re-added one starts with no history."""
        manager.start_policy("p1", _policy(None))
        _fire(_only_job(manager, "p1"))

        manager.delete_policy("p1")
        assert manager.get_policy_statuses() == []

        manager.start_policy("p1", _policy("0 * * * *"))
        assert manager.get_policy_statuses()[0].runs == []

    def test_deleting_a_policy_that_failed_to_set_up_drops_its_runs(self, manager):
        """Runs of a policy that never got a runner are dropped, and delete still reports not found."""
        with patch("worker.policy.runner.load_class", side_effect=ImportError("boom")):
            with pytest.raises(ImportError):
                manager.start_policy("p1", _policy(None))

        with pytest.raises(ValueError, match="not found"):
            manager.delete_policy("p1")
        assert manager.get_policy_statuses() == []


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


def _only_job(manager: PolicyManager, name: str):
    """Return the single scheduler job of a policy's runner."""
    [job] = manager.runners[name].scheduler.get_jobs()
    return job


def _fire(job) -> None:
    """Run a scheduler job now, in this thread, as the scheduler would."""
    job.func(*job.args, **job.kwargs)
