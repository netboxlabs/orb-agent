#!/usr/bin/env python
# Copyright 2026 NetBox Labs Inc
"""Tests for the device_model_source option (chassis part number vs reported model)."""

import pytest
from pydantic import ValidationError

from device_discovery.policy.models import Options


def test_default_is_part_number():
    """Without the option, drivers that read a part number send it."""
    assert Options().device_model_source == "part_number"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("part_number", "part_number"),
        ("reported", "reported"),
        (" Reported ", "reported"),
        ("PART_NUMBER", "part_number"),
        (b"reported", "reported"),
        (None, "part_number"),
        ("", "part_number"),
        ("  ", "part_number"),
    ],
)
def test_option_value_is_normalized(raw, expected):
    """Trim + lowercase; an empty value (null or blank, as an unset template variable gives) is the default."""
    assert Options(device_model_source=raw).device_model_source == expected


@pytest.mark.parametrize("raw", ["report", "pid", False, True, 0])
def test_unrecognized_value_warns_and_keeps_the_reported_model(raw, caplog):
    """Writing the key at all means opting out, so a value we cannot read keeps the reported model."""
    with caplog.at_level("WARNING"):
        opts = Options(device_model_source=raw)
    assert opts.device_model_source == "reported"
    assert any("device_model_source" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("raw", [["reported"], {"source": "reported"}])
def test_sequence_or_mapping_is_a_policy_error(raw):
    """A list or mapping names no source; refuse the policy rather than guess."""
    with pytest.raises(ValidationError):
        Options(device_model_source=raw)
