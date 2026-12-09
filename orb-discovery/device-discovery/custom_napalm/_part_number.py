# Copyright 2026 NetBox Labs Inc
"""
Send a chassis part number as the device type model, or keep the reported model.

A driver whose reported model is a description that no catalog device type
carries (``Nexus9000 C93180YC-FX Chassis``) reads the chassis's orderable part
number from the device inventory instead. Catalog device types carry that part
number, so the Diode NetBox plugin binds the device to one of them.
"""
from __future__ import annotations

import logging
from collections.abc import Callable

logger = logging.getLogger(__name__)

# (driver, host) pairs already warned about, so a device that never yields a
# part number warns once per process rather than on every run.
_warned: set[tuple[str, str]] = set()


def model_from_part_number(driver: str, host: str, reported: str, read: Callable[[], str | None]) -> str:
    """
    Return the chassis part number ``read`` finds, or ``reported``.

    ``read`` returns the part number, returns None when the inventory holds no
    chassis part number, or raises ValueError when the reply cannot be read
    (empty, unparseable, unsupported, or denied to the account's role). The last
    two keep the reported model: a reply that cannot be read is the same every
    run, so the model does not move between device types. Other errors propagate.
    """
    try:
        part_number = read()
    except ValueError as e:
        level = logging.DEBUG if (driver, host) in _warned else logging.WARNING
        _warned.add((driver, host))
        logger.log(
            level,
            "%s: %s: chassis part number not read (%s); sending the reported model %r",
            driver, host, e, reported,
        )
        return reported
    part_number = (part_number or "").strip()
    if not part_number:
        logger.debug("%s: %s: inventory lists no chassis part number; sending %r", driver, host, reported)
        return reported
    return part_number
