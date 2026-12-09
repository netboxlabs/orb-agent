"""Unit tests for custom_napalm._part_number."""

import logging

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
