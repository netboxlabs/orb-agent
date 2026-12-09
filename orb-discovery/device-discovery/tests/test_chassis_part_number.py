#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""
Tests for sending the chassis part number as the device type model.

Covers the runner's ``_apply_chassis_part_number`` gate, how its failure is
logged, and that the part number reaches every device reference translation
emits.
"""

from unittest.mock import MagicMock

import pytest

from device_discovery.policy.models import Config, Defaults, DeviceParameters, Options
from device_discovery.policy.runner import (
    PartNumberUnreadableError,
    PolicyRunner,
    _is_expected_target_failure,
)
from device_discovery.translate import translate_data, translate_device

PID = "N9K-C93180YC-FX"
REPORTED = "Nexus9000 C93180YC-FX Chassis"


def _runner(defaults: Defaults | None = None, **options) -> PolicyRunner:
    runner = PolicyRunner()
    runner.name = "test-policy"
    runner.config = Config(defaults=defaults or Defaults(), options=Options(**options))
    return runner


def _device(returns=None, side_effect=None) -> MagicMock:
    dev = MagicMock(spec=["get_chassis_part_number"])
    dev.get_chassis_part_number = MagicMock(return_value=returns, side_effect=side_effect)
    return dev


def _data() -> dict:
    return {"device": {"hostname": "sw1", "model": REPORTED, "vendor": "Cisco"}}


def _apply(runner: PolicyRunner, dev, data: dict) -> None:
    runner._apply_chassis_part_number(runner.config, dev, data["device"], "sw1")


# ---------------------------------------------------------------------------
# runner gate
# ---------------------------------------------------------------------------


def test_part_number_replaces_the_reported_model():
    """By default the driver's part number becomes the model."""
    data = _data()
    _apply(_runner(), _device(PID), data)
    assert data["device"]["model"] == PID


def test_part_number_is_stripped():
    """Whitespace around the part number never reaches the model."""
    data = _data()
    _apply(_runner(), _device(f"  {PID} \n"), data)
    assert data["device"]["model"] == PID


def test_policy_without_options_gets_the_default():
    """A policy with no options block still sends the part number."""
    runner = _runner()
    runner.config = Config(defaults=Defaults(), options=None)
    data = _data()
    _apply(runner, _device(PID), data)
    assert data["device"]["model"] == PID


def test_reported_option_never_calls_the_driver():
    """Opting out costs no command and keeps the reported model."""
    dev = _device(PID)
    data = _data()
    _apply(_runner(device_model_source="reported"), dev, data)
    dev.get_chassis_part_number.assert_not_called()
    assert data["device"]["model"] == REPORTED


def test_driver_without_the_method_is_skipped():
    """Drivers that read no part number send the reported model."""
    data = _data()
    _apply(_runner(), MagicMock(spec=[]), data)
    assert data["device"]["model"] == REPORTED


@pytest.mark.parametrize("value", [None, "", "   "])
def test_no_part_number_keeps_the_reported_model(value):
    """An inventory without a chassis part number is a stable answer: keep the reported model."""
    data = _data()
    _apply(_runner(), _device(value), data)
    assert data["device"]["model"] == REPORTED


@pytest.mark.parametrize("pinned", ["Nexus 93180YC-FX", "  Nexus 93180YC-FX "])
def test_pinned_model_skips_the_driver(pinned):
    """A model pinned in defaults wins anyway, so the inventory is not read and cannot fail the device."""
    dev = _device(side_effect=ValueError("show inventory returned no rows"))
    data = _data()
    _apply(_runner(Defaults(device=DeviceParameters(model=pinned))), dev, data)
    dev.get_chassis_part_number.assert_not_called()


def test_whitespace_pinned_model_skips_the_driver():
    """Translation sends any non-empty pinned model, whitespace included, so reading the inventory buys nothing."""
    dev = _device(PID)
    defaults = Defaults(device=DeviceParameters(model="  "))
    data = _data()
    _apply(_runner(defaults), dev, data)
    dev.get_chassis_part_number.assert_not_called()
    assert translate_device(data["device"], defaults).device_type.model == "  "


def test_empty_pinned_model_still_reads_the_part_number():
    """An empty pinned model pins nothing: translation falls back to the facts model, so the part number is read."""
    data = _data()
    _apply(_runner(Defaults(device=DeviceParameters(model=""))), _device(PID), data)
    assert data["device"]["model"] == PID


def test_unreadable_inventory_fails_the_run_and_names_the_escapes():
    """An unreadable inventory fails the device rather than flipping its model."""
    data = _data()
    with pytest.raises(PartNumberUnreadableError) as excinfo:
        _apply(_runner(), _device(side_effect=ValueError("show inventory returned no rows")), data)
    message = str(excinfo.value)
    assert "show inventory returned no rows" in message
    assert "override_defaults" in message
    assert "device_model_source: reported" in message
    assert data["device"]["model"] == REPORTED


@pytest.mark.parametrize("error", [OSError("session closed"), KeyError("productid"), RuntimeError("boom")])
def test_other_driver_errors_propagate_unchanged(error):
    """Transport errors and driver bugs keep their own type, so bugs stay loud and the opt-out is not suggested."""
    with pytest.raises(type(error)) as excinfo:
        _apply(_runner(), _device(side_effect=error), _data())
    assert excinfo.value is error


def test_non_string_part_number_fails_the_run():
    """A driver bug returning a non-string is not sent as a model."""
    with pytest.raises(PartNumberUnreadableError, match="int"):
        _apply(_runner(), _device(42), _data())


def test_unreadable_part_number_is_an_expected_failure(caplog):
    """It is logged as one WARNING line without a traceback, like a connection failure."""
    runner = _runner()
    with caplog.at_level("DEBUG", logger="device_discovery.policy.runner"):
        runner._log_target_failure("sw1", PartNumberUnreadableError("chassis part number unreadable: boom"))
    assert _is_expected_target_failure(PartNumberUnreadableError("x"))
    records = [r for r in caplog.records if "chassis part number unreadable" in r.getMessage()]
    assert records and records[0].levelname == "WARNING"
    assert records[0].exc_info is None


# ---------------------------------------------------------------------------
# translation
# ---------------------------------------------------------------------------


def test_defaults_device_model_still_wins():
    """A model pinned in the policy or a target's override_defaults beats the part number."""
    data = _data()
    _apply(_runner(), _device(PID), data)
    device = translate_device(data["device"], Defaults(device=DeviceParameters(model="Pinned Model")))
    assert device.device_type.model == "Pinned Model"


def _device_type_models(message, found: list) -> list:
    """Collect the model of every DeviceType nested anywhere in a proto message."""
    if message.DESCRIPTOR.name == "DeviceType":
        found.append(message.model)
    for field, value in message.ListFields():
        if field.message_type is None:
            continue
        # A repeated field arrives as a container, a singular one as the message itself.
        values = [value] if hasattr(value, "DESCRIPTOR") else value
        for item in values:
            if hasattr(item, "DESCRIPTOR"):
                _device_type_models(item, found)
    return found


def test_every_device_reference_carries_the_part_number():
    """Nested device references follow the device, so one switch never splits across two types."""
    data = {
        "device": {
            "hostname": "sw1",
            "model": REPORTED,
            "vendor": "Cisco",
            "serial_number": "FOC00000001",
            "os_version": "10.3(4a)",
            "interface_list": ["Ethernet1/1", "Vlan10"],
        },
        "interface": {
            "Ethernet1/1": {"is_up": True, "is_enabled": True},
            "Vlan10": {"is_up": True, "is_enabled": True},
        },
        "interface_ip": {"Vlan10": {"ipv4": {"192.0.2.1": {"prefix_length": 24}}}},
        "driver": "nxos_ssh",
        "defaults": Defaults(site="dc1"),
        "options": Options(),
    }
    _apply(_runner(), _device(PID), data)

    models = []
    for entity in translate_data(data):
        _device_type_models(entity, models)
    assert len(models) > 1, "expected nested device references besides the device itself"
    assert set(models) == {PID}
