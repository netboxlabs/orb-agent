"""Unit tests for custom_napalm._part_number."""

import logging
import threading

import pytest

from custom_napalm import _part_number
from custom_napalm._part_number import model_from_part_number


@pytest.fixture(autouse=True)
def _fresh_warn_once(monkeypatch):
    monkeypatch.setattr(_part_number, "_warned", set())


def _raises(message):
    def read():
        raise ValueError(message)

    return read


def test_part_number_replaces_the_reported_model():
    """The stripped part number is the model."""
    assert model_from_part_number("drv", "sw1", "Switch 48-port", lambda: "  PN-48  ") == "PN-48"


@pytest.mark.parametrize("value", [None, "", "   "])
def test_no_part_number_keeps_the_reported_model(value, caplog):
    """No chassis part number is a stable answer: the reported model, without a warning."""
    with caplog.at_level(logging.DEBUG):
        assert model_from_part_number("drv", "sw1", "Switch 48-port", lambda: value) == "Switch 48-port"
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_unreadable_part_number_keeps_the_reported_model_and_warns(caplog):
    """An unreadable reply keeps the reported model and says why."""
    with caplog.at_level(logging.DEBUG):
        model = model_from_part_number("drv", "sw1", "Switch 48-port", _raises("no rows"))
    assert model == "Switch 48-port"
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "sw1" in warnings[0] and "no rows" in warnings[0]
    assert "Switch 48-port" not in warnings[0], "the driver may still replace the reported model, so the warning does not name it"


def test_unreadable_part_number_warns_once_per_driver_and_host(caplog):
    """Repeats log at DEBUG; each driver and host pair warns once."""
    with caplog.at_level(logging.DEBUG):
        for _ in range(3):
            model_from_part_number("drv", "sw1", "M", _raises("denied"))
        model_from_part_number("drv", "sw2", "M", _raises("denied"))
        model_from_part_number("other", "sw1", "M", _raises("denied"))
    warned = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warned) == 3
    repeats = [r for r in caplog.records if r.levelno == logging.DEBUG and "denied" in r.getMessage()]
    assert len(repeats) == 2


def test_other_errors_propagate():
    """Session errors and bugs are not swallowed."""
    def read():
        raise ConnectionError("session closed")

    with pytest.raises(ConnectionError):
        model_from_part_number("drv", "sw1", "M", read)


def test_a_suppressed_warning_is_given_on_the_next_run(caplog):
    """Driver probes silence this logger; the warning a probe could not log is still given by the real run."""
    logger = logging.getLogger("custom_napalm._part_number")
    saved = logger.level
    try:
        logger.setLevel(logging.CRITICAL)
        model_from_part_number("drv", "sw1", "M", _raises("denied"))
        logger.setLevel(logging.NOTSET)
        with caplog.at_level(logging.WARNING, logger="custom_napalm._part_number"):
            model_from_part_number("drv", "sw1", "M", _raises("denied"))
    finally:
        logger.setLevel(saved)
    assert [r.levelno for r in caplog.records] == [logging.WARNING]


def test_log_lines_carry_no_line_breaks(caplog):
    """A hostname or a device reply with line breaks cannot forge a log line."""
    with caplog.at_level(logging.DEBUG):
        for _ in range(2):
            model_from_part_number("drv", "10.0.0.1\r\nforged", "M", _raises("denied\rforged\nline"))
        model_from_part_number("drv", "10.0.0.2\nforged", "M", lambda: None)
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 3
    assert not [m for m in messages if "\r" in m or "\n" in m]


class _RendezvousSet(set):
    """A set whose membership test waits briefly for a second caller, to open the check-then-add window."""

    def __init__(self):
        super().__init__()
        self._barrier = threading.Barrier(2)

    def __contains__(self, item):
        found = super().__contains__(item)
        try:
            self._barrier.wait(timeout=0.5)
        except threading.BrokenBarrierError:
            pass
        return found


def test_concurrent_runs_warn_once(monkeypatch, caplog):
    """Two polls of one device at the same moment still give one warning."""
    monkeypatch.setattr(_part_number, "_warned", _RendezvousSet())
    threads = [
        threading.Thread(target=model_from_part_number, args=("drv", "sw1", "M", _raises("denied"))) for _ in range(2)
    ]
    with caplog.at_level(logging.DEBUG):
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert [r.levelno for r in caplog.records] == [logging.WARNING, logging.DEBUG]
