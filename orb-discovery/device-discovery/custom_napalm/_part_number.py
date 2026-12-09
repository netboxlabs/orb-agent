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
import threading
from collections.abc import Callable

logger = logging.getLogger(__name__)

# (driver, host) pairs already warned about, so a device that never yields a
# part number warns once per process rather than on every run. Polls run on
# scheduler threads, so the check and the add happen under one lock.
_warned: set[tuple[str, str]] = set()
_warned_lock = threading.Lock()


def one_line(value: object) -> str:
    """
    The text of value on one line, so a reply it quotes cannot forge a log line.

    The same collapse as device_discovery.log_config.flatten_message, which
    custom_napalm does not import.
    """
    return " ".join(str(value).split())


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
        # A driver probe silences this logger: a warning it drops is not recorded
        # as given, so the real run still logs it.
        with _warned_lock:
            first = (driver, host) not in _warned and logger.isEnabledFor(logging.WARNING)
            if first:
                _warned.add((driver, host))
        level = logging.WARNING if first else logging.DEBUG
        logger.log(
            level,
            "%s: %s: chassis part number not read (%s); keeping the reported model",
            driver,
            one_line(host),
            one_line(e),
        )
        return reported
    part_number = (part_number or "").strip()
    if not part_number:
        logger.debug(
            "%s: %s: inventory lists no chassis part number; keeping the reported model", driver, one_line(host)
        )
        return reported
    return part_number
