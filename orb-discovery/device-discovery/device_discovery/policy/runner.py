#!/usr/bin/env python
# Copyright 2024 NetBox Labs Inc
"""Device Discovery Policy Runner."""

import copy
import logging
import time
import traceback
import uuid
from datetime import datetime, timedelta
from typing import Any

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.base import BaseTrigger
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from jnpr.junos.exception import (
    ConnectAuthError as JunosConnectAuthError,
)
from jnpr.junos.exception import (
    ConnectClosedError as JunosConnectClosedError,
)
from jnpr.junos.exception import (
    ConnectError as JunosConnectError,
)
from jnpr.junos.exception import (
    ConnectNotMasterError as JunosConnectNotMasterError,
)
from jnpr.junos.exception import (
    ConnectRefusedError as JunosConnectRefusedError,
)
from jnpr.junos.exception import (
    ConnectTimeoutError as JunosConnectTimeoutError,
)
from jnpr.junos.exception import (
    ConnectUnknownHostError as JunosConnectUnknownHostError,
)
from jnpr.junos.exception import (
    ProbeError as JunosProbeError,
)
from napalm import get_network_driver
from napalm.base.exceptions import ConnectionException
from ncclient.transport.errors import SessionError as NetconfSessionError
from ncclient.transport.errors import TransportError as NetconfTransportError
from netmiko.exceptions import NetmikoAuthenticationException
from paramiko.ssh_exception import SSHException

from device_discovery.client import Client
from device_discovery.discovery import (
    DriverMismatchError,
    discover_device_driver,
    driver_session,
    facts_mismatch,
    supported_drivers,
)
from device_discovery.log_config import configure_default_logging, failure_text, flatten_message
from device_discovery.metrics import get_metric
from device_discovery.policy.models import (
    Config,
    Defaults,
    Napalm,
    Options,
    Status,
    host_endpoint,
    merge_override_defaults,
    scope_endpoint,
)
from device_discovery.policy.portscan import (
    expand_hostnames,
    find_reachable_hosts,
)
from device_discovery.policy.run import RunStatus, RunStore

# Set up logging
configure_default_logging()
logger = logging.getLogger(__name__)


class PartNumberUnreadableError(Exception):
    """The driver could not read the chassis part number sent as the device type model."""


# Per-target failures that are routine in a discovery sweep rather than bugs:
# a host that is alive on the scanned port but is not a manageable device.
# These log as ONE WARNING with no traceback; everything else keeps ERROR plus
# full exc_info so real defects stay diagnosable.
#
# Both entries are required. Do not collapse this tuple:
#   * napalm's NetworkDriver._netmiko_open (napalm/base/base.py) catches ONLY
#     NetMikoTimeoutException and re-raises ConnectionException. Nothing there
#     catches authentication failure.
#   * netmiko declares NetmikoAuthenticationException on paramiko's
#     AuthenticationException (netmiko/exceptions.py), so it is not a
#     NapalmException at all -- issubclass(..., ConnectionException) is False.
# A rejected credential therefore propagates raw, and dropping the second
# entry restores the full ~63-record traceback wall for exactly the case
# reported in #494 ("unable to log into the device with the provided
# credentials").
#
# ConnectionException already subsumes napalm's ConnectAuthError,
# ConnectTimeoutError, ConnectionClosedException and UnsupportedVersion, so
# they are not listed. PyEZ (junos) raises its own connection errors outside
# napalm's, so they are listed by name. ConnectClosedError means the device
# dropped the session: the runner runs no RPC after closing it. PyEZ's base
# ConnectError also wraps any bug inside connect, so it counts only when the
# error it kept is a transport one (see _is_expected_target_failure). ncclient's
# transport and session errors, refused logins included, are listed for the
# NETCONF drivers that raise them raw.
# Builtin TimeoutError / ConnectionError / socket.gaierror are deliberately
# EXCLUDED: Client().ingest runs inside the same catch-all, so widening this
# would relabel a dead Diode endpoint as a per-host connection failure and
# send the operator hunting devices while ingestion is down.
_EXPECTED_TARGET_FAILURES = (
    ConnectionException,
    NetmikoAuthenticationException,
    JunosConnectAuthError,
    JunosConnectRefusedError,
    JunosConnectTimeoutError,
    JunosConnectUnknownHostError,
    JunosConnectNotMasterError,
    JunosProbeError,
    JunosConnectClosedError,
    NetconfTransportError,
    NetconfSessionError,
    DriverMismatchError,
    PartNumberUnreadableError,
)


# How many left-out addresses the log line names before it counts the rest.
_LISTED_NAMED = 10


def _sanitize(hostname: str) -> str:
    """A scope hostname without the line breaks a log line or job name cannot carry."""
    return hostname.replace("\r\n", "").replace("\n", "")


def _name_withheld(scope: Napalm, config: Config) -> bool:
    """
    Whether the device goes out without a name, so facts that name nothing do no harm.

    Mirrors translate's emit_device_name: the name is withheld only when the
    device can be matched without it, by netbox_id or asset tag.
    """
    if config.options is None or config.options.emit_device_name:
        return False
    device = config.defaults.device if config.defaults else None
    asset_tag = device.asset_tag if device else None
    return scope.netbox_id is not None or bool(asset_tag and asset_tag.strip())


def _is_expected_target_failure(error: BaseException) -> bool:
    """
    Report whether a per-target failure is an expected unreachable/unauthenticated host.

    Evaluated on the raised object only. The ``__cause__`` / ``__context__``
    chain is deliberately NOT walked: a driver bug that surfaces while a
    connection error is being handled must stay UNEXPECTED and keep its
    traceback. PyEZ's base ConnectError is judged by the original error it
    keeps in ``msg``, which is the transport failure or the bug it wrapped.
    """
    if isinstance(error, _EXPECTED_TARGET_FAILURES):
        return True
    return isinstance(error, JunosConnectError) and isinstance(
        getattr(error, "msg", None), (NetconfTransportError, NetconfSessionError, SSHException, EOFError, OSError)
    )


class PolicyRunner:
    """Policy Runner class."""

    def __init__(self):
        """Initialize the PolicyRunner."""
        self.name = ""
        # Identifies this runner, not the policy it serves. A deleted policy
        # can have a job still in flight (stop() shuts the scheduler down with
        # wait=False), so per-run state keyed on the policy name would let that
        # late job write state the policy's replacement then reads.
        self.instance_id = uuid.uuid4().hex
        self.scopes = dict[str, Napalm]()
        self.config = None
        self.status = Status.NEW
        self.scheduler = BackgroundScheduler()
        self.run_store = None
        self.active_host_jobs: dict[tuple[str, str], str] = {}
        # Scopes whose driver came from discovery rather than the policy.
        self.discovered_drivers: set[int] = set()

    def _validate_discovery_drivers(self):
        """
        Validate the discovery_drivers option against supported_drivers.

        Raises
        ------
            Exception: If discovery_drivers is empty or contains unknown driver names.

        """
        drivers = self.config.options.discovery_drivers
        if drivers is None:
            return
        if not drivers:
            self.scheduler.shutdown()
            raise Exception(
                f"Policy {self.name}: discovery_drivers must not be empty. "
                f"Supported drivers are: {supported_drivers}."
            )
        invalid = [d for d in drivers if d not in supported_drivers]
        if invalid:
            self.scheduler.shutdown()
            raise Exception(
                f"Policy {self.name}: discovery_drivers contains unknown drivers: {invalid}. "
                f"Supported drivers are: {supported_drivers}."
            )

    def setup(
        self, name: str, config: Config, scopes: list[Napalm], run_store: RunStore
    ):
        """
        Set up the policy runner.

        Args:
        ----
            name: Policy name.
            config: Configuration data containing site information.
            scopes: scope data for the devices.
            run_store: RunStore instance for tracking runs.

        """
        self.name = name.replace("\r\n", "").replace("\n", "")
        self.config = config
        self.run_store = run_store

        self.config = self.config or Config(defaults=Defaults(), options=Options())
        self.config.defaults = self.config.defaults or Defaults()
        self.config.options = self.config.options or Options()

        self.scheduler.start()
        self._validate_discovery_drivers()

        # A device with its own entry is discovered from that entry alone, so
        # the policy's ranges leave it out rather than reach it a second time.
        own_entries = {
            e
            for e in (
                scope_endpoint(s.model_copy(update={"hostname": _sanitize(s.hostname)}))
                for s in scopes
            )
            if e is not None
        }

        set_telemetry = True
        for scope in scopes:
            sanitized_hostname = _sanitize(scope.hostname)
            if scope.driver and scope.driver not in supported_drivers:
                self.scheduler.shutdown()
                raise Exception(
                    f"Policy {self.name}, Hostname {sanitized_hostname}: specified driver '{scope.driver}' "
                    f"was not found in the current installed drivers list: {supported_drivers}."
                )

            hostnames, parsed_as_range = expand_hostnames(sanitized_hostname)
            if parsed_as_range and len(hostnames) > 1:
                hostnames = self._without_own_entries(hostnames, scope, own_entries, sanitized_hostname)
                if not hostnames:
                    continue

            if self.config.schedule is not None:
                logger.info(
                    f"Policy {self.name}, Hostname {sanitized_hostname}: Scheduled to run with '{self.config.schedule}'"
                )
                trigger = CronTrigger.from_crontab(self.config.schedule)
            else:
                logger.info(
                    f"Policy {self.name}, Hostname {sanitized_hostname}: One-time run"
                )
                trigger = DateTrigger(run_date=datetime.now() + timedelta(seconds=1))

            id = str(uuid.uuid4())
            self.scopes[id] = scope

            config = self.config.model_copy(deep=True)
            if scope.override_defaults is not None:
                config.defaults = merge_override_defaults(
                    config.defaults, scope.override_defaults
                )

            if parsed_as_range:
                logger.info(
                    f"Policy {self.name}, Hostname {sanitized_hostname}: Expanded to {len(hostnames)} addresses"
                )
                self.scheduler.add_job(
                    self.run_scan,
                    id=id,
                    name=f"Policy {self.name}, Hostname {sanitized_hostname}",
                    trigger=trigger,
                    args=[hostnames, trigger, scope, config],
                    misfire_grace_time=None,
                )
            else:
                self.scheduler.add_job(
                    self.run,
                    id=id,
                    name=f"Policy {self.name}, Hostname {sanitized_hostname}",
                    trigger=trigger,
                    args=[id, scope, config],
                    misfire_grace_time=None,
                )
            if set_telemetry:
                set_telemetry = False
                self.scheduler.add_job(
                    self.telemetry,
                    id=str(uuid.uuid4()),
                    name=f"Policy {self.name}, telemetry",
                    trigger=trigger,
                )
            self.status = Status.RUNNING

        active_policies = get_metric("active_policies")
        if active_policies:
            active_policies.add(1, {"policy": self.name})

    def _without_own_entries(
        self, hostnames: list[str], scope: Napalm, own_entries: set[str], sanitized_hostname: str
    ) -> list[str]:
        """A range's addresses, less those the policy also lists as targets of their own."""
        if not own_entries:
            return hostnames
        listed = {h for h in hostnames if host_endpoint(h, scope.optional_args) in own_entries}
        if not listed:
            return hostnames
        kept = [h for h in hostnames if h not in listed]
        named = [h for h in hostnames if h in listed][:_LISTED_NAMED]
        more = f" and {len(listed) - len(named)} more" if len(listed) > len(named) else ""
        logger.info(
            f"Policy {self.name}, Hostname {sanitized_hostname}: Leaving out "
            f"{', '.join(named)}{more}, discovered from their own scope entries"
        )
        return kept

    def telemetry(self):
        """Telemetry job."""
        policy_executions = get_metric("policy_executions")
        if policy_executions:
            policy_executions.add(1, {"policy": self.name})

    def _discover_driver(self, scope: Napalm, sanitized_hostname: str, discovery_drivers: list[str] | None) -> bool:
        """
        Discover the device driver if not provided.

        Args:
        ----
            scope: Scope data for the device.
            sanitized_hostname: Sanitized hostname for logging.
            discovery_drivers: Optional list of driver names to restrict discovery to.
                When None, all supported drivers are tried.

        Returns:
        -------
            bool: True if driver discovery succeeded or wasn't needed, False otherwise.

        """
        if scope.driver is None:
            logger.info(
                f"Policy {self.name}, Hostname {sanitized_hostname}: Driver not informed, discovering it"
            )
            scope.driver = discover_device_driver(scope, drivers=discovery_drivers, policy=self.name)
            if scope.driver is None:
                self.status = Status.FAILED
                logger.warning(
                    f"Policy {self.name}, Hostname {sanitized_hostname}: Not able to discover device driver"
                )
                return False
            self.discovered_drivers.add(id(scope))
        return True

    def _collect_device_data(
        self,
        scope: Napalm,
        sanitized_hostname: str,
        config: Config,
        run_id: str,
    ) -> int:
        """
        Connect to device and collect data.

        Args:
        ----
            scope: Scope data for the device.
            sanitized_hostname: Sanitized hostname for logging.
            config: Configuration data containing site information.
            run_id: Run identifier for ingest and per-entity metadata.

        Returns:
        -------
            int: Number of entities ingested.

        """
        np_driver = get_network_driver(scope.driver)
        logger.info(
            f"Policy {self.name}, Hostname {sanitized_hostname}: Getting information"
        )

        # Measure device connection time
        connection_start_time = time.perf_counter()
        # A copy, as drivers pop keys from optional_args and the next run
        # needs them.
        with driver_session(
            np_driver(
                scope.hostname,
                scope.username,
                scope.password,
                scope.timeout,
                copy.deepcopy(scope.optional_args),
            ),
            f"Policy {self.name}, Hostname {sanitized_hostname}",
        ) as device:
            connection_duration = (time.perf_counter() - connection_start_time) * 1000
            device_connection_latency = get_metric("device_connection_latency")
            if device_connection_latency:
                device_connection_latency.record(
                    connection_duration,
                    {
                        "policy": self.name,
                        "hostname": sanitized_hostname,
                        "driver": scope.driver,
                    },
                )

            facts = self._checked_facts(device, scope, config)
            self._apply_chassis_part_number(config, device, facts, sanitized_hostname)
            data = {
                "driver": scope.driver,
                "device": facts,
                "interface": device.get_interfaces(),
                "interface_ip": device.get_interfaces_ip(),
                "defaults": config.defaults,
                "options": config.options,
                "netbox_id": scope.netbox_id,
                "target_hostname": sanitized_hostname,
            }
            # Only retrieve config if at least one capture flag is enabled
            if config.options and (
                config.options.capture_running_config
                or config.options.capture_startup_config
            ):
                try:
                    sanitized = config.options.sanitize_config is not False
                    data["config"] = device.get_config(sanitized=sanitized)
                except Exception as e:
                    logger.warning(
                        f"Policy {self.name}, Hostname {sanitized_hostname}: Error getting config: "
                        f"{flatten_message(e)}. Continuing without config data."
                    )
            try:
                data["vlan"] = device.get_vlans()
            except Exception as e:
                logger.warning(
                    f"Policy {self.name}, Hostname {sanitized_hostname}: Error getting VLANs: "
                    f"{flatten_message(e)}. Continuing without VLAN data."
                )
            get_iface_vlans = getattr(device, "get_interfaces_vlans", None)
            if callable(get_iface_vlans):
                try:
                    data["interfaces_vlans"] = get_iface_vlans()
                except Exception as e:
                    logger.warning(
                        f"Policy {self.name}, Hostname {sanitized_hostname}: "
                        f"Error getting interface VLANs: {flatten_message(e)}. "
                        "Continuing without interface-VLAN data."
                    )
            self._collect_lag_membership(config, device, data, sanitized_hostname)
            self._collect_interfaces_vlan_id(config, device, data, sanitized_hostname)
            get_chassis_members = getattr(device, "get_chassis_members", None)
            if callable(get_chassis_members):
                try:
                    data["chassis_members"] = get_chassis_members()
                except Exception as e:
                    logger.warning(
                        f"Policy {self.name}, Hostname {sanitized_hostname}: "
                        f"Error getting chassis members: {flatten_message(e)}. "
                        "Continuing without chassis data."
                    )
            self._collect_modules(config, device, data, sanitized_hostname)
            self._collect_network_instances(config, device, data, sanitized_hostname)

        # Ingest after the session closes: it waits on a lock shared by
        # every job, and the device should not hold a session meanwhile.
        metadata = {
            "policy_name": self.name,
            "policy_instance": self.instance_id,
            "hostname": sanitized_hostname,
        }
        entity_count = Client().ingest(metadata, data, run_id=run_id)
        discovery_success = get_metric("discovery_success")
        if discovery_success:
            discovery_success.add(1, {"policy": self.name})
        return entity_count

    def _checked_facts(self, device: Any, scope: Napalm, config: Config) -> dict:
        """The device's facts, refused when they show the driver does not fit the device."""
        facts = device.get_facts()
        mismatch = facts_mismatch(facts)
        if mismatch and not _name_withheld(scope, config):
            error = DriverMismatchError(f"'{scope.driver}' driver does not fit this device: {mismatch}")
            # A discovered driver is discovered again next run, rather than refused every run.
            if id(scope) in self.discovered_drivers:
                self.discovered_drivers.discard(id(scope))
                scope.driver = None
            raise error
        return facts

    def _apply_chassis_part_number(
        self,
        config: Config,
        device,
        facts: dict,
        sanitized_hostname: str,
    ) -> None:
        """
        Send the driver's chassis part number as the device type model, unless the policy opts out.

        Skipped when the policy opts out, when defaults.device.model pins the
        model (it wins in translation anyway), and for drivers without
        get_chassis_part_number(). A driver answering None (no chassis part
        number in an inventory it read) keeps the reported model. A ValueError
        (an inventory it could not read) fails the device: falling back would
        send the reported model on that run only, moving the device to another
        device type and back. Any other error propagates unchanged, so
        transport failures and driver bugs are reported as they are anywhere
        else in the collection.
        """
        options = config.options
        if options is not None and options.device_model_source != "part_number":
            return
        pinned = config.defaults.device.model if config.defaults and config.defaults.device else None
        if pinned:
            return
        get_chassis_part_number = getattr(device, "get_chassis_part_number", None)
        if not callable(get_chassis_part_number):
            return
        hint = (
            "To discover it anyway, pin its model with override_defaults.device.model "
            "on a scope entry of its own for this address, or set "
            "options.device_model_source: reported for the whole policy "
            "(its other devices then send their reported model too)."
        )
        try:
            part_number = get_chassis_part_number()
        except ValueError as e:
            raise PartNumberUnreadableError(
                f"chassis part number unreadable: {flatten_message(e)}. {hint}"
            ) from e
        if part_number is None:
            return
        if not isinstance(part_number, str):
            raise PartNumberUnreadableError(
                f"chassis part number unreadable: the driver returned "
                f"{type(part_number).__name__}, not a string. {hint}"
            )
        part_number = part_number.strip()
        if part_number:
            logger.debug(
                f"Policy {self.name}, Hostname {sanitized_hostname}: "
                f"sending chassis part number {part_number!r} as the device type model"
            )
            facts["model"] = part_number

    def _collect_interfaces_vlan_id(
        self,
        config: Config,
        device,
        data: dict,
        sanitized_hostname: str,
    ) -> None:
        """
        Call the driver's optional get_interfaces_vlan_id() when prefix VLANs are on.

        The map is only consumed by ``emit_prefix_vlan: svi-name``, so with that
        option or emit_prefixes off no device command is issued. Drivers without the method are
        skipped silently; a failure costs only the device-reported VLAN IDs, and
        the SVI-name fallback still applies.
        """
        options = config.options
        if not (options and options.emit_prefix_vlan == "svi-name" and options.emit_prefixes):
            return
        get_interfaces_vlan_id = getattr(device, "get_interfaces_vlan_id", None)
        if not callable(get_interfaces_vlan_id):
            return
        try:
            data["interfaces_vlan_id"] = get_interfaces_vlan_id()
        except Exception as e:
            logger.warning(
                f"Policy {self.name}, Hostname {sanitized_hostname}: "
                f"Error getting interface VLAN IDs: {flatten_message(e)}. "
                "Continuing with SVI-name VLANs only."
            )

    def _collect_lag_membership(
        self,
        config: Config,
        device,
        data: dict,
        sanitized_hostname: str,
    ) -> None:
        """
        Call the driver's optional get_interfaces_lag() unless emit_lag_membership is off.

        Drivers without the method are skipped silently. A failure is logged
        and costs only the lag references, never the device's discovery cycle.
        """
        if config.options and config.options.emit_lag_membership is False:
            return
        get_interfaces_lag = getattr(device, "get_interfaces_lag", None)
        if not callable(get_interfaces_lag):
            return
        try:
            data["interfaces_lag"] = get_interfaces_lag()
        except Exception as e:
            logger.warning(
                f"Policy {self.name}, Hostname {sanitized_hostname}: "
                f"Error getting LAG membership: {flatten_message(e)}. "
                "Continuing without LAG membership."
            )

    def _collect_modules(
        self,
        config: Config,
        device: Any,
        data: dict,
        sanitized_hostname: str,
    ) -> None:
        """
        Call the driver's optional get_modules() when discover_modules is enabled.

        Gated by config.options.discover_modules ('off' is a no-op). The
        driver itself decides whether to emit a standalone or per-member
        envelope based on its own chassis introspection — the runner is
        agnostic. Exceptions from the driver are logged at WARNING and
        data['modules'] is set to None so the translator falls through
        to the existing single-Device path.
        """
        if not (config.options and config.options.discover_modules != "off"):
            return
        get_modules = getattr(device, "get_modules", None)
        if not callable(get_modules):
            return
        try:
            data["modules"] = get_modules()
        except Exception as e:
            logger.warning(
                f"Policy {self.name}, Hostname {sanitized_hostname}: "
                f"Error getting modules: {flatten_message(e)}. "
                "Continuing without module data."
            )
            data["modules"] = None

    def _collect_network_instances(
        self,
        config: Config,
        device: Any,
        data: dict,
        sanitized_hostname: str,
    ) -> None:
        """
        Call the driver's get_network_instances() when discover_vrfs is enabled.

        Gated by config.options.discover_vrfs (False is a no-op). The NAPALM
        base class defines get_network_instances() raising NotImplementedError,
        so drivers without support land in the except branch: discovery
        continues without VRF data and the gap is logged at WARNING.
        """
        if not (config.options and config.options.discover_vrfs):
            return
        get_network_instances = getattr(device, "get_network_instances", None)
        if not callable(get_network_instances):
            return
        try:
            data["network_instances"] = get_network_instances()
        except Exception as e:
            logger.warning(
                f"Policy {self.name}, Hostname {sanitized_hostname}: "
                f"Error getting network instances: {flatten_message(e)}. "
                "Continuing without VRF data."
            )

    def _log_target_failure(self, sanitized_hostname: str, error: Exception) -> None:
        """
        Log a per-target discovery failure at a level matching how odd it is.

        Expected transport and authentication failures emit exactly ONE
        physical line at WARNING with the message flattened and no traceback --
        the agent splits stderr per newline, so one logical record must be one
        line. Their traceback is still recoverable at DEBUG, as a single
        newline-escaped line.

        Anything unexpected keeps ERROR with full exc_info. Diagnosability of
        real bugs must not regress in service of quieting a routine condition.
        The discipline matches custom_napalm/junos.py and aruba_aoscx.py:
        expected signal goes quiet, unexpected stays loud.

        Args:
        ----
            sanitized_hostname: target the failure belongs to.
            error: the exception that reached the per-target catch-all.

        """
        message = f"Policy {self.name}, Hostname {sanitized_hostname}: {failure_text(error)}"

        if not _is_expected_target_failure(error):
            # exc_info takes the instance, not True, so this helper does not
            # depend on being called inside an active except block.
            logger.error(message, exc_info=error)
            return

        logger.warning(message)
        if logger.isEnabledFor(logging.DEBUG):
            formatted = "".join(
                traceback.format_exception(type(error), error, error.__traceback__)
            )
            # One physical line: newlines escaped, so the agent's per-line
            # stderr split cannot fan this back out. Un-escape with
            #   printf '%b\n' "<the traceback: value>"
            escaped = formatted.replace("\\", "\\\\").replace("\n", "\\n")
            logger.debug(f"{message} | traceback: {escaped}")

    def run_scan(
        self, hostnames: list[str], trigger: BaseTrigger, scope: Napalm, config: Config
    ):
        """
        Scan hostnames for reachable ports and schedule discovery jobs.

        Args:
        ----
            hostnames: Hostnames or addresses expanded from the policy scope.
            trigger: Trigger used when scheduling discovery jobs for reachable hosts.
            scope: Base scope data for the devices.
            config: Configuration data containing defaults and options.

        """
        options = config.options or Options()
        ports = options.port_scan_ports
        timeout = options.port_scan_timeout

        # Get original hostname from scope for parent tracking
        original_hostname = scope.hostname.replace("\r\n", "").replace("\n", "")

        # CREATE RUN FOR SCAN OPERATION
        scan_run = self.run_store.create_run(
            policy_name=self.name,
            target=original_hostname,
            parent_target="",
        )

        # Created BEFORE this check so a scope that expanded to nothing still
        # leaves a run behind. expand_hostnames returns an empty list for a
        # target over the expansion cap; returning silently here would report
        # the policy as RUNNING with no history for it, which is less visible
        # than a range that scans and finds nothing reachable (recorded as
        # FAILED below).
        if not hostnames:
            self.run_store.update_run(
                policy_name=self.name,
                target=original_hostname,
                run_id=scan_run.id,
                status=RunStatus.FAILED,
                error=Exception("Target expanded to no addresses"),
                entity_count=0,
                driver=None,
            )
            return

        try:
            results = find_reachable_hosts(hostnames, ports, timeout)
            reachable_count = sum(1 for v in results.values() if v)

            if reachable_count == 0:
                logger.warning(
                    f"Policy {self.name}, Hostname {original_hostname}: No reachable hosts found in range"
                )
                self.run_store.update_run(
                    policy_name=self.name,
                    target=original_hostname,
                    run_id=scan_run.id,
                    status=RunStatus.FAILED,
                    error=Exception("No reachable hosts found in range"),
                    entity_count=0,
                    driver=None,
                )
                return

            self.run_store.update_run(
                policy_name=self.name,
                target=original_hostname,
                run_id=scan_run.id,
                status=RunStatus.COMPLETED,
                error=None,
                entity_count=reachable_count,
            )

            for hostname in hostnames:
                sanitized_hostname = hostname.replace("\r\n", "").replace("\n", "")
                existing_job_id = self.active_host_jobs.get((original_hostname, sanitized_hostname))
                if existing_job_id and self.scheduler.get_job(existing_job_id):
                    logger.debug(
                        f"Policy {self.name}, Hostname {sanitized_hostname}: Discovery job already active, skipping"
                    )
                    continue
                if results.get(hostname):
                    logger.info(
                        f"Policy {self.name}, Hostname {sanitized_hostname}: Reachable port found, scheduling discovery job"
                    )
                    id = str(uuid.uuid4())
                    self.scopes[id] = scope.model_copy(update={"hostname": sanitized_hostname, "netbox_id": None})
                    # Runs now: the scan's own tick has started, so the trigger
                    # alone would wait a whole period for the first discovery.
                    self.scheduler.add_job(
                        self.run_with_parent,
                        id=id,
                        name=f"Policy {self.name}, Hostname {sanitized_hostname}",
                        trigger=trigger,
                        args=[id, self.scopes[id], config, original_hostname],
                        misfire_grace_time=None,
                        next_run_time=datetime.now(),
                    )
                    self.active_host_jobs[(original_hostname, sanitized_hostname)] = id
                else:
                    logger.info(
                        f"Policy {self.name}, Hostname {sanitized_hostname}: No reachable port found, skipping"
                    )
        except Exception as e:
            logger.error(
                f"Policy {self.name}, Error during port scan for {original_hostname}: {failure_text(e)}"
            )
            # UPDATE SCAN RUN AS FAILED
            self.run_store.update_run(
                policy_name=self.name,
                target=original_hostname,
                run_id=scan_run.id,
                status=RunStatus.FAILED,
                error=e,
                entity_count=0,
                driver=None,
            )

    def run(self, id: str, scope: Napalm, config: Config):
        """
        Run the device driver code for a single scope item.

        Args:
        ----
            id: Job ID.
            scope: scope data for the device.
            config: Configuration data containing site information.

        """
        discovery_start_time = time.perf_counter()
        sanitized_hostname = scope.hostname.replace("\r\n", "").replace("\n", "")

        # CREATE RUN AT START
        run = self.run_store.create_run(
            policy_name=self.name,
            target=sanitized_hostname,
            parent_target="",
        )

        # Try to discover driver if needed
        discovery_drivers = config.options.discovery_drivers if config.options else None
        if not self._discover_driver(scope, sanitized_hostname, discovery_drivers):
            # UPDATE RUN ON DRIVER DISCOVERY FAILURE
            self.run_store.update_run(
                policy_name=self.name,
                target=sanitized_hostname,
                run_id=run.id,
                status=RunStatus.FAILED,
                error=Exception("Not able to discover device driver"),
                entity_count=0,
                driver=None,
            )
            return

        logger.info(
            f"Policy {self.name}, Hostname {sanitized_hostname}: Get driver '{scope.driver}'"
        )
        # A refused discovered driver is forgotten, so failure metrics use this copy.
        driver = scope.driver

        try:
            discovery_attempts = get_metric("discovery_attempts")
            if discovery_attempts:
                discovery_attempts.add(1, {"policy": self.name})

            # Collect data from device
            entity_count = self._collect_device_data(scope, sanitized_hostname, config, run.id)

            # UPDATE RUN ON SUCCESS
            self.run_store.update_run(
                policy_name=self.name,
                target=sanitized_hostname,
                run_id=run.id,
                status=RunStatus.COMPLETED,
                error=None,
                entity_count=entity_count,
                driver=scope.driver,
            )

            # Record total discovery duration
            discovery_latency = get_metric("discovery_latency")
            if discovery_latency:
                discovery_duration = (time.perf_counter() - discovery_start_time) * 1000
                discovery_latency.record(
                    discovery_duration,
                    {
                        "policy": self.name,
                        "hostname": sanitized_hostname,
                        "driver": scope.driver,
                    },
                )

        except Exception as e:
            # UPDATE RUN ON FAILURE
            self.run_store.update_run(
                policy_name=self.name,
                target=sanitized_hostname,
                run_id=run.id,
                status=RunStatus.FAILED,
                error=e,
                entity_count=0,
                driver=None,
            )

            discovery_failure = get_metric("discovery_failure")
            if discovery_failure:
                discovery_failure.add(1, {"policy": self.name})
            self._log_target_failure(sanitized_hostname, e)
            # Still record discovery duration on failure
            discovery_latency = get_metric("discovery_latency")
            if discovery_latency:
                discovery_duration = (time.perf_counter() - discovery_start_time) * 1000
                discovery_latency.record(
                    discovery_duration,
                    {
                        "policy": self.name,
                        "hostname": sanitized_hostname,
                        "driver": str(driver),
                        "status": "failed",
                    },
                )

    def run_with_parent(
        self, id: str, scope: Napalm, config: Config, parent_target: str
    ):
        """
        Run the device driver code for a single scope item with parent tracking.

        This is used for targets discovered from range scans to maintain the
        parent-child relationship.

        Args:
        ----
            id: Job ID.
            scope: scope data for the device.
            config: Configuration data containing site information.
            parent_target: Parent target that this target was discovered from.

        """
        discovery_start_time = time.perf_counter()
        sanitized_hostname = scope.hostname.replace("\r\n", "").replace("\n", "")

        # CREATE RUN WITH PARENT
        run = self.run_store.create_run(
            policy_name=self.name,
            target=sanitized_hostname,
            parent_target=parent_target,
        )

        # Try to discover driver if needed
        discovery_drivers = config.options.discovery_drivers if config.options else None
        if not self._discover_driver(scope, sanitized_hostname, discovery_drivers):
            # UPDATE RUN ON DRIVER DISCOVERY FAILURE
            self.run_store.update_run(
                policy_name=self.name,
                target=sanitized_hostname,
                run_id=run.id,
                status=RunStatus.FAILED,
                error=Exception("Not able to discover device driver"),
                entity_count=0,
                driver=None,
            )
            return

        logger.info(
            f"Policy {self.name}, Hostname {sanitized_hostname}: Get driver '{scope.driver}'"
        )
        # A refused discovered driver is forgotten, so failure metrics use this copy.
        driver = scope.driver

        try:
            discovery_attempts = get_metric("discovery_attempts")
            if discovery_attempts:
                discovery_attempts.add(1, {"policy": self.name})

            # Collect data from device
            entity_count = self._collect_device_data(scope, sanitized_hostname, config, run.id)

            # UPDATE RUN ON SUCCESS
            self.run_store.update_run(
                policy_name=self.name,
                target=sanitized_hostname,
                run_id=run.id,
                status=RunStatus.COMPLETED,
                error=None,
                entity_count=entity_count,
                driver=scope.driver,
            )

            # Record total discovery duration
            discovery_latency = get_metric("discovery_latency")
            if discovery_latency:
                discovery_duration = (time.perf_counter() - discovery_start_time) * 1000
                discovery_latency.record(
                    discovery_duration,
                    {
                        "policy": self.name,
                        "hostname": sanitized_hostname,
                        "driver": scope.driver,
                    },
                )

        except Exception as e:
            # UPDATE RUN ON FAILURE
            self.run_store.update_run(
                policy_name=self.name,
                target=sanitized_hostname,
                run_id=run.id,
                status=RunStatus.FAILED,
                error=e,
                entity_count=0,
                driver=None,
            )

            discovery_failure = get_metric("discovery_failure")
            if discovery_failure:
                discovery_failure.add(1, {"policy": self.name})
            self._log_target_failure(sanitized_hostname, e)
            # Still record discovery duration on failure
            discovery_latency = get_metric("discovery_latency")
            if discovery_latency:
                discovery_duration = (time.perf_counter() - discovery_start_time) * 1000
                discovery_latency.record(
                    discovery_duration,
                    {
                        "policy": self.name,
                        "hostname": sanitized_hostname,
                        "driver": str(driver),
                        "status": "failed",
                    },
                )

    def stop(self):
        """Stop the policy runner."""
        self.scheduler.shutdown(wait=False)
        active_policies = get_metric("active_policies")
        if active_policies:
            active_policies.add(-1, {"policy": self.name})
        self.status = Status.FINISHED
