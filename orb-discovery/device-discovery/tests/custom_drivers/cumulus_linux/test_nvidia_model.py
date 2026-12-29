"""NVIDIA EEPROM product names carry a leading M that the catalog model does not."""

import pytest

from custom_napalm.cumulus_linux import _nvidia_catalog_model


@pytest.mark.parametrize(
    ("model", "vendor", "want"),
    [
        ("MSN3700C", "NVIDIA", "SN3700C"),
        ("MSN2700", "NVIDIA", "SN2700"),
        ("MSN4600", "NVIDIA", "SN4600"),
        ("MSN4700D", "NVIDIA", "SN4700D"),
        # Already the catalog spelling.
        ("SN5600", "NVIDIA", "SN5600"),
        ("SN2410M", "NVIDIA", "SN2410M"),
        # An orderable part number, from the part-number fallback.
        ("MSN2700-CS2FO", "NVIDIA", "MSN2700-CS2FO"),
        ("MSN6600-LD", "NVIDIA", "MSN6600-LD"),
        # Another maker's name is its own.
        ("MSN2700", "VendorA", "MSN2700"),
        ("Unknown", "NVIDIA", "Unknown"),
        ("", "NVIDIA", ""),
    ],
)
def test_nvidia_catalog_model(model, vendor, want):
    """Only an NVIDIA product name of the form M + Spectrum model loses its M."""
    assert _nvidia_catalog_model(model, vendor) == want
