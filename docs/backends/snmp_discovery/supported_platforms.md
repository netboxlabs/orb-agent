# SNMP Discovery — Supported Platforms

This page lists the vendors with bundled device model coverage for the [SNMP discovery](./README.md) backend.

The backend works with **any SNMPv1, SNMPv2c, or SNMPv3 capable device**. Entity discovery (interfaces, IP addresses, VLANs, LAG membership, and cables when `discover_cables` is on) is derived from standard MIBs (IF-MIB, IP-MIB, LLDP-MIB, BRIDGE-MIB, etc.) and is therefore vendor-agnostic.

What differs by vendor is the **device model name** populated in NetBox. snmp-discovery resolves a device's `sysObjectID` OID against a library of bundled YAML lookup extensions, turning the raw OID into a recognizable model name (for example `catalyst2955C12` instead of `.1.3.6.1.4.1.9.1.489`). Where NDX catalogs the model unambiguously, the name is the NDX device type's model (`Catalyst 9300-48H`), so the device binds to the type imported from NDX; other models keep their existing name. When no match is found, the raw OID is kept. For Cisco, HP ProCurve and ArubaOS-Switch, Palo Alto Networks, Arista and Aruba CX, a standalone device whose chassis row reports its part number in ENTITY-MIB `entPhysicalModelName` is named after that instead (see [Device Model Lookup](./README.md#device-model-lookup) for the exact `sysObjectID` arcs).

> Compatibility note: coverage of a vendor file does not guarantee that every product line or firmware variant has a model entry. Report gaps via a GitHub issue against [orb-agent](https://github.com/netboxlabs/orb-agent/issues).

## Bundled device model lookup extensions

The following vendor files ship with orb-agent and orb-discovery, providing device model resolution for their equipment:

| Vendor / Family | Lookup file |
|-----------------|-------------|
| 3Com | `a3com.yaml` |
| Alvarion | `alvarion.yaml` |
| APC (Schneider Electric) | `apc.yaml` |
| Arista | `arista.yaml` |
| HPE Aruba Networking | `aruba.yaml` |
| ATEN | `aten.yaml` |
| ATTO Technology | `atto.yaml` |
| Bachmann BlueNet 2 | `bachmann-bluenet2.yaml` |
| Broadcom cable modem | `brcm-cm.yaml` |
| Brocade (Ruckus / Extreme) | `brocade.yaml` |
| Cadant | `cadant.yaml` |
| Check Point | `checkpoint.yaml` |
| Ciena | `ciena.yaml` |
| Cisco | `cisco.yaml` |
| Citrix | `citrix.yaml` |
| Colubris (HPE) | `colubris.yaml` |
| CyberPower | `cyberpower.yaml` |
| DASAN Networks | `dasan.yaml` |
| Dell Networking | `dell-networking.yaml` |
| Dell EMC OS10 / SmartFabric | `dellemc-os10.yaml` |
| D-Link DES-7200 | `des7200.yaml` |
| Eaton | `eaton.yaml` |
| Extreme Networks | `extreme.yaml` |
| Dell Force10 | `f10.yaml` |
| F5 Networks | `f5.yaml` |
| Fortinet | `fortinet.yaml` |
| FS.com | `fs.yaml` |
| Hirschmann HM2 | `hm2.yaml` |
| HPE | `hpe.yaml` |
| Infoblox | `infoblox.yaml` |
| Juniper | `juniper.yaml` |
| Lenovo | `lenovo.yaml` |
| NVIDIA Mellanox | `mellanox.yaml` |
| Cisco Meraki | `meraki.yaml` |
| MikroTik | `mikrotik.yaml` |
| MX Digital | `mx-digital.yaml` |
| MX | `mx.yaml` |
| MY | `my.yaml` |
| NetApp | `netapp.yaml` |
| NETGEAR | `netgear.yaml` |
| Juniper NetScreen (legacy) | `netscreen.yaml` |
| NOS | `nos.yaml` |
| Nutanix | `nutanix.yaml` |
| OG | `og.yaml` |
| Palo Alto Networks | `pan.yaml` |
| Cisco PCube / SCE | `pcube.yaml` |
| QTECH | `qtech.yaml` |
| Raritan | `raritan.yaml` |
| RDN | `rdn.yaml` |
| Redline Communications | `redline.yaml` |
| Rittal CMC III | `rittal-cmc-iii.yaml` |
| Riverbed | `riverbed.yaml` |
| Ruckus / CommScope | `ruckus.yaml` |
| Schleifenbauer | `schleifenbauer.yaml` |
| Silver Peak (Aruba EdgeConnect) | `silverpeak.yaml` |
| TP-Link | `tplink.yaml` |
| Tripp Lite (Eaton) | `tripp-lite.yaml` |
| Ubiquiti | `ubiquiti.yaml` |
| Vertiv | `vertiv.yaml` |
| VMware | `vmware.yaml` |
| WatchGuard | `watchguard.yaml` |
| Waystream | `waystream.yaml` |
| World Wide Packets (Ciena) | `wwp.yaml` |
| Yamaha | `yamaha.yaml` |

The authoritative list and the contents of each file live at [orb-discovery/snmp-discovery/data/lookup_extensions](https://github.com/netboxlabs/orb-agent/tree/develop/orb-discovery/snmp-discovery/data/lookup_extensions).

Manufacturer-level resolution (SNMP enterprise number → vendor name) is handled by [`manufacturers.yaml`](https://github.com/netboxlabs/orb-agent/blob/develop/orb-discovery/snmp-discovery/data/manufacturers.yaml), which covers the full IANA Private Enterprise Number registry.

## Extending device coverage

You can add or override lookup data without rebuilding the agent. See the [Device Model Lookup](./README.md#device-model-lookup) section of the SNMP Discovery docs for the `lookup_extensions_dir` option and the YAML format for custom files.

## Device serial

The device serial comes from the standard `ENTITY-MIB::entPhysicalSerialNum` on the chassis row (`entPhysicalClass = chassis(3)` at the root of `entPhysicalTable`), vendor-neutrally; this is also what drives [stack detection](./README.md#switch-stacks--virtual-chassis). Two shapes leave that column with nothing usable: a platform that implements no `entPhysicalTable` at all, and one whose chassis row carries an empty serial while serial-column strings appear only on contained components (USB controllers, fans), which are never the device's own serial and are never selected as it. On those platforms the serial is read from the vendor's chassis-serial scalar instead:

| Vendor | Fallback source | Walked when |
|---|---|---|
| Juniper | JUNIPER-MIB `jnxBoxSerialNo` (`1.3.6.1.4.1.2636.3.1.3.0`) | `sysObjectID` under enterprise `1.3.6.1.4.1.2636.` |
| MikroTik | MIKROTIK-MIB `mtxrSerialNumber` (`1.3.6.1.4.1.14988.1.1.7.3.0`) | `sysObjectID` under enterprise `1.3.6.1.4.1.14988.` |

A populated standard chassis serial always wins: the fallback is consulted only when `ENTITY-MIB` yielded no chassis row with a serial, so a Junos platform that does publish one (QFX5100, for example) is unaffected, and on a Virtual Chassis the master serial stays pinned to the lowest member's chassis row. When neither source answers, the serial is left unset rather than guessed.

## VRF membership

VRFs and their interface membership come from the MIB tiers listed in the [VRFs](./README.md#vrfs) section of the README: the standard MPLS-L3VPN-STD-MIB, its pre-standard predecessor, CISCO-VRF-MIB, and JUNIPER-VPN-MIB for membership on Junos platforms whose agent omits the standard membership table. All four model BGP/MPLS VPNs, so a routing instance of another kind (a Junos `virtual-router`, for example) is not visible over SNMP on any tier and is documented as a limitation there.

| Platform | Status |
|---|---|
| Juniper Junos EX (VRF table published, standard membership table absent) | Membership via JUNIPER-VPN-MIB `jnxVpnIfTable`, `bgpIpVpn` rows only — verified on a physical switch against a NETCONF control; `virtual-router` instances are not discoverable over SNMP |
| Any platform publishing `mplsL3VpnIfConfTable` or the pre-standard equivalent | Vendor-neutral via the standard tiers |
| Cisco VRF-lite without the MPLS MIBs | CISCO-VRF-MIB, no route distinguisher |

## LAG membership

Member-port → aggregate associations (`Interface.lag`) come from the standard `IEEE8023-LAG-MIB::dot3adAggPortTable`, so any device that implements it is covered with no vendor branch. Aggregates themselves are ordinary interface rows typed `lag` from `ifType` 161 or from [their name](./interface.md#2-lag-names-speed-and-snmp-iftype). Junos is the one platform with a documented wrinkle: its aggregation ports are the logical units (`xe-0/0/0.0`), which are normalised to the physical port before the reference is emitted, since NetBox does not accept a LAG parent on a virtual interface. Which members are logical is decided on the device's reported `ifType`, so a channelized lane keeps its own membership rather than collapsing onto the un-channelized port. Details and the refusal rules are in the [LAG membership](./README.md#lag-membership) section of the README.

| Platform | Status |
|---|---|
| Juniper Junos (QFX5100, EX4550 — logical-unit members) | Vendor-neutral via IEEE8023-LAG-MIB — tested against device walks |
| Any platform publishing `dot3adAggPortAttachedAggID` / `dot3adAggPortSelectedAggID` keyed by physical-port `ifIndex` | Vendor-neutral via IEEE8023-LAG-MIB |

## Cables

Cables (`discover_cables`) come from LLDP-MIB: `lldpLocChassisId`, `lldpLocPortTable` and `lldpRemTable`. No vendor MIB is read, so any device that implements LLDP-MIB is covered. The option and its rules are in the [Cables](./README.md#cables) section of the README.

* A device that hides LLDP-MIB can still be the far end of a link that another device finds by name, when the chassis MAC it sends over LLDP is the MAC of one of its interfaces. When that interface is not sent, such as one `interface_exclude_patterns` leaves out, the device must send its `sysName` over LLDP too.
* An LLDP local port number whose own port ID names no interface, by name or by MAC, is placed only where the device's other ports prove the numbering. A number read as an ifIndex is not placed where the bridge port table gives it another interface, unless that table contradicts the IDs of two other ports too. On a device whose `sysObjectID` is under `1.3.6.1.4.1.2636` the number is read as the ifIndex.
* A port ID given as an interface name or as a locally assigned ID names the interface that has it as `ifName`, in any letter case, or else one that has it as `ifDescr`. Only when there is none, a short form of either counts too, whichever of the two is the short one: `Gi1/0/1` matches `GigabitEthernet1/0/1`, and `GE1/0/1` does not. A name of `eth` and a number, such as `eth0`, matches only itself: a switch that runs on Linux can have that management port beside a port `Ethernet0`. Of several interfaces with that `ifName` it names the port, and none when two of them are ports, whatever their `ifDescr`, unless they go by one name in NetBox. Of ports that do, and of others that it names alike, the one whose other name matches too, or that has no other, is taken. When there is no such one, or more than one, the LLDP port is not placed. Neither are two LLDP ports that lead to one interface.
* LLDP runs on Ethernet, so no cable ends on an interface whose `ifType` is not an [Ethernet one](./interface.md#snmp-iftype-mappings), such as a VLAN interface, a LAG or a layer of an optical port, whatever type it is sent with. Where a device gives an Ethernet port another `ifType`, set the port's type with [`interface_patterns`](./interface.md#user-defined-interface-patterns). For the `ifType` `other` (1) a name that the [built-in patterns](./interface.md#built-in-patterns) know is enough. Neither helps an interface that has the `ifName` of one with an Ethernet `ifType`: it is taken for a layer of that port. A VLAN or IP interface with an Ethernet `ifType` passes for a port: set its type to `virtual` in the same way. No cable ends on an interface that gives no `ifType` either, and no pattern changes that.
* A port ID names an interface that cannot carry a cable only when it is the whole name of that interface and has a letter or a dot in it. A label such as `1`, which is also the name of the interface of VLAN 1 on some devices, or `Port1`, which the LAG name `Po1` is short for, names none. Neither does a MAC that only such interfaces have, sub-interfaces aside.
* When an LLDP port gives a MAC as its ID that no port has but one [sub-interface](./interface.md#subinterface-detection-and-parent-tracking) does, it is placed there, which proves nothing about the numbering. When several sub-interfaces have the MAC, it is not placed.
* Where none of a device's port IDs names an interface, or each that does names three or more ports, the agent looks for what its numbers stand for. Every LLDP port has to lead to an interface that can carry a cable: by its port ID read as an ifIndex, or else by its LLDP port number read as an ifIndex, or else by that number in the bridge port table. An LLDP port number must not lead to a port other than those its port ID names. One port that only LLDP lists, such as a management port, may lead to none and is then left out: its number is in neither the interface table nor the bridge port table, and is higher than all the others by more than the device has ports.
* A port ID fits a port when both end in the same number and the one with more numbers has those of the other in their order, as `port-007` and `1/7` do for `Ethernet1/0/7`. The agent compares them with the `ifName` of every port, or else with the `ifDescr` of every port. The speed that a name such as `10GE1/0/7` starts with is not one of its numbers. A PROFINET port ID such as `port-007-00001` is read with its slot, the second number, before the port, and without the device name that can follow after a dot. A port ID without a number says nothing, and neither does a MAC, a network address, a number sent as bytes instead of text, or text that someone typed (an interface alias or a port component).
* Two or more numbers higher than a count of the ports gets to are no count. LLDP port numbers that high are looked up in the bridge port table when it has a row for each. Otherwise numbers that high are ifIndexes, unless the table gives one of the ports another interface. LLDP port numbers also need rows for two of them, or port IDs that do not say otherwise. Port IDs say otherwise when one does not fit its own port, unless two or more fit theirs with numbers that no other port has. One whose last number is its LLDP port number, such as `port 7` or `1/7` on port 7, says nothing.
* Lower LLDP port numbers can be a count in any order. They are looked up in the bridge port table when it has a row for each of two or more LLDP ports and for no other port that can carry a cable, unless the port IDs say otherwise. In any other case the port IDs have to prove them: each has to fit its own port, and two or more with numbers that no other port has.
* Many devices list a LAG in the bridge port table in place of its members. So when the table has the row of a LAG, and rows for two or more LLDP ports that all give the interface with the port's number as its ifIndex, an LLDP port without a row is taken to have one that does the same. A LAG is an interface of type `lag`: where a device gives its LAGs another `ifType` and names that are not built-in [LAG names](./interface.md#2-lag-names-speed-and-snmp-iftype), set the type with [`interface_patterns`](./interface.md#user-defined-interface-patterns).
* Where every LLDP port number, however high, is the ifIndex of a port, and the bridge port table gives one of them another interface, the port IDs have to prove which of the two holds. One whose last number is its LLDP port number proves nothing here.
* An agent that counts the ports in an order of its own, or only those LLDP is on for, can look like one that sends ifIndexes or bridge port numbers: when it gives the count as the port ID, or when its bridge port table lists the same ports or a LAG in place of some. Its cables then stand on the wrong ports. When the agent can give interface names as port IDs, have it do so.
* A device that returns no `lldpLocPortTable`, and whose `sysObjectID` is not under `1.3.6.1.4.1.2636`, places none of the neighbors it reports, since nothing proves how its numbers read. Its neighbors are counted as `local_port_not_sent`, and it gets cables only from what the other end reports.
* Some LLDP agents send a chassis or port ID with the NUL that ends its text as a C string, and others do not. One NUL after text is left out of the ID, except after a single character in an ID whose subtype is local or missing: the two bytes can be a port number.
* RouterOS can give a port of a bridge or a bond an LLDP port ID with their names before the port's, such as `bridge1/ether2`. When the device has a bridge or a bond of that name and no interface has the whole ID as its name, the ID is read as the name after it, here `ether2`. The bridge or the bond must not be one that `interface_exclude_patterns` leaves out.
* A Linux server whose bridge, bond or VLAN interface has the MAC of its network port gets no cable on that port while its LLDP agent gives the MAC as the port ID, since several interfaces have it (`local_port_not_sent` at the server, `port_ambiguous` or `port_not_found` at the switch). Have the agent give interface names, in lldpd with `configure lldp portidsubtype ifname`. A VLAN interface named after the port, such as `eno1.100`, does no harm.
* LLDP-V2-MIB is not read.

## Interface ↔ VLAN associations

Switchport-to-VLAN association discovery is built on standard MIBs with vendor overlays:

| Layer | MIB / OID root | What it provides |
|-------|----------------|------------------|
| **Generic** | Q-BRIDGE-MIB (RFC 4363, `1.3.6.1.2.1.17.7.1.4`) + BRIDGE-MIB `dot1dBasePortIfIndex` | VLAN catalog (`dot1qVlanStaticTable` — names + admin status), per-port PVID (`dot1qPvid`), per-VLAN egress + untagged port lists (`dot1qVlanStatic{Egress,Untagged}Ports`, and `dot1qVlanCurrent{Egress,Untagged}Ports`, per column, wherever the static table has no row), read as the bitmap the MIB defines, or, on Junos only, as the comma-separated bridge port numbers it publishes by default when the values could not be bitmaps. Required for trunk classification. A port is access when its one VLAN is the one it is untagged in, or the one its PVID names when the device publishes no untagged row for that VLAN; any VLAN a port is only tagged in makes it a trunk, one tagged VLAN included, and a PVID of 0 is read as no untagged VLAN rather than as VLAN 0. |
| **Cisco overlay** | CISCO-VLAN-MEMBERSHIP-MIB `vmMembershipTable`, CISCO-VOICE-VLAN-MIB `vmVoiceVlanId`, CISCO-VTP-MIB `vlanTrunkPortTable` (trunk state, configured allowed VLAN bitmaps for 1–4094, active VLAN bitmaps, native VLAN) | Access VLAN refinement, voice VLAN promotion, and trunk membership from configured allowed VLANs intersected with active VLANs. Reports `tagged-all` only when all 4094 VLANs are configured as allowed; reports the native VLAN only when carried. Incomplete or empty active membership leaves existing switchport configuration unchanged. Cisco enterprise-prefix gated; skipped when CISCOSB overlay data is available. |
| **CISCOSB overlay** | CISCOSB private `vlan` group (`1.3.6.1.4.1.9.6.1.101.48`): `vlanPortModeState`, `vlanAccessPortModeVlanId`, `vlanTrunkPortModeNativeVlanId`, `vlanTrunkModeList1to1024` to `vlanTrunkModeList3073to4094` | Access and trunk classification on Cisco small-business switches, where the standard sources are wrong rather than absent: each port's mode, access VLAN, trunk native VLAN and trunk member VLANs. Indexed by `ifIndex` rather than bridge port. Shares the Cisco vendor gate above. |
| **Juniper overlay** | JUNIPER-VLAN-MIB `jnxExVlanTable` (`1.3.6.1.4.1.2636.3.40.1.5.1.5.1`): `jnxExVlanName`, `jnxExVlanTag` | Resolves the internal number some Junos platforms key `dot1qVlanStaticTable` by to the real 802.1Q tag, so VLANs reach NetBox under the ID the operator configured. Walked only when `sysObjectID` falls under enterprise prefix `1.3.6.1.4.1.2636.`, and acted on only when the two tables corroborate each other. On the Junos platforms measured, those that key the static table by the tag already do not publish this table and are untouched. |
| **Huawei catalog** | HUAWEI-VLAN-MIB `hwVlanMIBTable` (`1.3.6.1.4.1.2011.5.6.1.1`): `hwVlanIndex`, `hwVlanName`, `hwVlanPorts`, `hwVlanRowStatus` | The VLAN catalog and port membership on Huawei platforms that implement no Q-BRIDGE-MIB at all, notably SmartAX OLTs (MA5600T / MA5608T), which answer "No Such Object" for `dot1qVlanStaticTable`, `dot1qPortVlanTable` and `dot1dBasePortTable`. Supplies VLAN IDs, names and status; a VLAN with no configured description has no `hwVlanName` row and is emitted under the `VLAN<vid>` placeholder. `hwVlanPorts` is laid out as the MIB describes — eight octets per slot, sixty-four ports per slot, ports ascending from the low bit — not as an RFC PortList, and arrives from real devices as hexadecimal text; the slot/port positions are translated to interfaces through `ifName`, which carries frame/slot/port on this platform (`ethernet0/2/0`). Membership is applied as `mode: tagged` + `tagged_vlans`; the platform publishes no PVID, so `untagged_vlan` stays unset. Applied only when every set bit resolves to a walked physical port — a bit naming a port the device does not have refuses the whole device, which is also what rejects a wrong bit order. Walked only when `sysObjectID` falls under enterprise prefix `1.3.6.1.4.1.2011.`. Where a Huawei switch also answers Q-BRIDGE, the standard tables are used and this column's names only fill VIDs they do not cover. |

When a switchport has both Q-BRIDGE membership and Cisco overlay rows, the overlay refines the generic classification. `vmMembershipTable` supplies access VLANs on non-trunk ports, and `vmVoiceVlanId` promotes voice VLANs into the tagged list. Cisco's `vlanTrunkPortTable` identifies trunks, including on NX-OS where `vmMembershipTable` can also contain trunk-port rows. A trunk's `vmVlan` is never treated as its access VLAN.

For Cisco trunks, configured allowed-VLAN bitmaps covering VLANs 1–4094 are intersected with the active-VLAN bitmaps. The resulting membership is reported as `tagged`, or `tagged-all` when the configured allowed set contains all 4094 VLANs. The native VLAN is reported untagged only when it is in the resulting membership. If the active bitmap data is empty or incomplete, existing switchport classification is preserved rather than replaced with an inferred configuration. When CISCOSB overlay data is available, Cisco VTP trunk classification is skipped so the CISCOSB result takes precedence.

**Cisco VTP VLAN names:** CISCO-VTP-MIB `vtpVlanName` rows supply names for VLANs already discovered through other inventory sources or referenced by qualifying interfaces, including Cisco trunks with valid configured and active membership. Unless `emit_prefix_vlan` is `svi-name`, a VTP name alone does not create a VLAN, including reserved or unused VLANs; in that mode, with `emit_prefixes` on, every VTP row is emitted as a VLAN. A VID that two VTP management domains name differently takes neither name and is treated as unnamed, unless `dot1qVlanStaticName` names it. With `create_unknown_vlans: false`, an interface-referenced VLAN is emitted only if the device names it; unnamed VLANs are not created as placeholders. A device-reported name such as `VLAN2500` counts as known, unlike a locally generated fallback name. `tagged-all` trunks do not create individual VLAN entities from their allowed-VLAN bitmaps; other interfaces may independently reference those VLANs. The VTP name walk is available independently of the prefix settings, but VTP names alone do not establish a VLAN catalog for default-PVID classification.

On classic Cisco IOS without usable Q-BRIDGE membership, `vmMembershipTable` can still classify access ports because its rows are indexed by `ifIndex`. Cisco maintains a BRIDGE-MIB instance per VLAN, so the default SNMP context may expose only VLAN 1's bridge ports. Trunk membership requires the corresponding CISCO-VTP-MIB bitmap rows; it cannot be reconstructed from `vmMembershipTable` alone.

The CISCOSB overlay is different in kind from the Cisco one: on those switches the generic sources are not merely absent but actively wrong. `dot1qPvid` answers 1 for every port whatever the port is configured for, and the per-VLAN egress/untagged masks come back empty, so Q-BRIDGE alone reports the whole switch as access VLAN 1. Where these private columns are present they therefore take precedence.

The overlay reads each port's mode from `vlanPortModeState`: 11 for an access port, 12 for a trunk. The MIB leaves the values undocumented. These are the values the switches report, and on one whose `dot1qVlanCurrentTable` was walked, every forwarding port agrees with them. A port keeps both its access and its trunk settings whichever mode it is in, so the mode decides which of them describes it:

- An access port carries its access VLAN untagged.
- A trunk carries its member VLANs tagged and its native VLAN untagged, the native VLAN only when it is one of the members. Only VLANs the device reports in its VLAN table are tagged, since the member lists can name VLANs that were never created. A trunk allowing all of 1-4094 (`allowed vlan all`) is reported as `tagged-all`.
- An access port or trunk whose rows for that mode were not returned is left out, so NetBox keeps what it holds rather than receiving what the standard tables say. So is a port the switch's other CISCOSB columns name but its mode column, answered for other ports, does not.
- A port with another mode value, or on a switch that does not answer the mode column at all, only has its untagged VLAN corrected, from the access VLAN or failing that the trunk native VLAN, and gets access mode if it had none. The agent logs those ports, with their mode values, once per poll of the switch.

Diode applies partial updates and cannot clear a field. A trunk with no untagged VLAN therefore keeps any untagged VLAN NetBox already holds, such as one an earlier version wrote when it read the port as access, and a trunk with no tagged VLAN keeps any tagged VLANs it had. Remove those by hand.

**Where the two tables disagree, the configured one wins.** `dot1qVlanCurrentTable` reports what is forwarding now; `dot1qVlanStaticTable` and `dot1qPvid` are configuration, which is what NetBox is meant to hold. So a port missing from a current-table untagged mask does not lose the VLAN its PVID names, and a port named by one does not move off it. That second rule needs a PVID worth trusting. No PVID is, where the device configures the VLAN it names and leaves this port out of it. The MIB's default of 1 has to clear a second bar as well: some other port on the device must report a VLAN that was set, so the column is known to be maintained at all. Failing either, the mask stands instead.

**VLANs known only from the current table reach NetBox under a placeholder
name.** That table has no name column, so a VLAN it is the only evidence for is
emitted as `VLAN<vid>` like any other VLAN a port references and the device does
not name. Where NetBox already holds that VID under an operator's name, the
placeholder is written over it, so `create_unknown_vlans: false` is the way to
keep the association without the rename. This is how the Eltex port-channels in
the report are recovered: the VLAN they are in is the one VLAN the device does
not name.

**A VLAN a port egresses untagged is never reported as a tagged VLAN.** Only one VLAN fits `untagged_vlan`, and a device can name several, so the rest are left off the interface rather than published as the opposite of what its mask said. A VLAN whose membership is configured and whose untagged row is only operational is the exception: it is reported tagged, since the row that was not trusted to name the untagged VLAN does not delete a configured membership either.

**A PVID alone is not always configuration.** RFC 4363 gives `dot1qPvid` a DEFVAL of 1, so a bridge with VLAN filtering disabled still answers 1 for every port because the agent must return something. A port reporting that default is left unclassified, and no VLAN is created for it, when **both** hold: the device published no VLAN of its own anywhere (no static names or row statuses, no membership masks, no current-table masks, no Huawei catalog, no Juniper enterprise names), and no port on it reports a PVID the operator had to set. Either one alone is not enough: a switch reporting VLAN 130 on one port and 1 on another is telling us both.

The Juniper overlay is narrower than either: it changes the VLAN **ID** a row is reported under, nothing else. It acts only when the enterprise table resolves every static row, no two rows contest a tag, and the two tables agree on at least one VLAN's name and contradict on none — the last is what tells an index-keyed switch apart from one already keyed by the tag, which must be left alone. Falling any of those leaves the walk untouched and logs why, so the VLANs stay wrong rather than becoming wrong in a new way.

Three operator-visible consequences. An untagged bridge domain (Junos reports it at tag 0) is not emitted as a VLAN. A port whose PVID cannot be pinned to exactly one VLAN is reported as having no untagged VLAN rather than being guessed at. And on Junos ELS, where the switch decorates every bridge domain name as `<name>+<tag>`, the decoration is stripped — so a VLAN already in NetBox as `office+100` is renamed to `office`.

**After upgrading a switch discovered before this existed**, its VLANs are in NetBox under the old internal indices. Diode applies partial updates, so nothing removes them: the correctly-numbered VLANs appear alongside the stale ones, which have to be deleted by hand along with the interface references to them.

### Device coverage

| Device class | Generic Q-BRIDGE | Vendor overlay | Result |
|--------------|------------------|---------------|--------|
| Arista EOS, Aruba CX, Juniper Junos ELS, HPE Comware, Extreme EXOS (recent), Cumulus Linux / SONiC, Dell OS10 | ✅ Full | n/a | Access + trunk classification, real VLAN names |
| Classic Cisco IOS (e.g. Catalyst 2960, 2950) | ⚠️ None or partial | ✅ Available | Access via `vmMembershipTable`; trunks via CISCO-VTP-MIB configured/active VLAN bitmaps when published |
| Cisco IOS-XE (e.g. Catalyst 3850, 9400) | ⚠️ Sometimes empty pre-16.x | ✅ Available | Access via Cisco overlay; trunk allowed/native VLANs via CISCO-VTP-MIB bitmaps when published |
| Cisco NX-OS | ⚠️ Q-BRIDGE present, trunk membership often vendor-only | ✅ Available | Access via Cisco overlay; trunks via configured ∩ active CISCO-VTP-MIB VLAN bitmaps, without requiring Q-BRIDGE membership masks |
| Cisco small business (Catalyst 1200/1300, CBS/SG series) | ❌ Present but wrong: `dot1qPvid` answers 1 on every port, egress/untagged masks empty | ✅ CISCOSB overlay | Access ports on their access VLAN; trunks with their native VLAN untagged and member VLANs tagged, or `tagged-all` when every VLAN is allowed |
| Dell Networking X-series (measured: X1052 `1.3.6.1.4.1.674.10895.3073`, X4012 `1.3.6.1.4.1.674.10895.3075`) | ⚠️ Present, but every `dot1qVlanStaticTable` port list is empty and `dot1qPvid` answers 1 on every port | n/a | Membership from `dot1qVlanCurrentTable`, read as configuration in place of the empty static lists: access ports on their VLAN, trunks with their native VLAN untagged and member VLANs tagged. That table also lists ports a VLAN gained at runtime (through GVRP, for example), which are reported the same way. Applies on any device under enterprise `1.3.6.1.4.1.674.` that publishes static port lists naming no port, where no port reports a PVID other than 1. Each VLAN in the static table whose current row answers both port lists is read from it; the others hold no port |
| Pre-ELS Junos (e.g. EX4550) | ⚠️ Present, but `dot1qVlanStaticTable` is keyed by an internal index | ✅ Juniper overlay | VLAN catalog at the real tags once the two VLAN tables corroborate each other; left untranslated with a warning when they do not |
| Huawei SmartAX OLT (MA5600T / MA5608T) | ❌ Not implemented (`dot1qVlanStaticTable`, `dot1qPortVlanTable` and `dot1dBasePortIfIndex` all answer "No Such Object") | ✅ Huawei catalog | VLAN entities with IDs, names and status; uplink ethernet ports carrying a VLAN get `mode: tagged` with it in `tagged_vlans`, translated from `hwVlanPorts` through `ifName`. No `untagged_vlan` (no PVID source). GPON UNI ports receive VLANs through service-ports, which this does not read, so they carry no associations |
| MikroTik RouterOS 6 (measured: CCR1016-12S-1S+, 6.49.21) | ❌ `dot1qVlanStaticTable` and `dot1qVlanCurrentTable` answer "No Such Object"; `dot1qPvid` answers 1 on every bridge port | n/a (no VLAN ID found in a full MIKROTIK-MIB walk) | No VLAN entities or associations from SNMP. Routed VLAN interfaces (`/interface vlan`) are discovered without their VLAN ID; use [device discovery](../device_discovery/README.md) over SSH for RouterOS VLANs. RouterOS 7 has not been measured |
| Cisco WLC (e.g. 9800), routers, anything without `dot1dBasePortIfIndex` | n/a | n/a | No interface mutations from Q-BRIDGE (refused by design — see Bridge-port translation below), only from vendor tables keyed by ifIndex such as the Cisco overlay; VLAN catalog still emitted if `dot1qVlanStaticTable` is present |

**Voice VLAN (Cisco):** when `vmVoiceVlanId` returns a valid VID (in 1..4094), an access port is promoted to `mode=tagged` with the access VLAN as untagged and the voice VLAN as tagged — same NetBox-mapping convention as device-discovery. Sentinel values are filtered: `0` (no voice), `4095` (dot1p-only / priority-tagged), `4096` (untagged voice rides the access VLAN). Voice-on-trunk is not promoted (would create double-tagging).

**Bridge-port translation:** Q-BRIDGE port masks are encoded by `dot1dBasePort`, not `ifIndex`. snmp-discovery walks `BRIDGE-MIB::dot1dBasePortIfIndex` (`1.3.6.1.2.1.17.1.4.1.2`) and translates bridge-port → ifIndex before emitting Interface mutations. **If this table is missing**, snmp-discovery refuses to mutate Interface entities from Q-BRIDGE (VLAN entities are still emitted from the static catalog) — there is no "bridge-port == ifIndex" fallback because that assumption silently produces wrong cross-references on switches that allocate bridge ports separately from ifIndex. Vendor tables keyed by ifIndex, such as the Cisco `vmMembershipTable` and the Huawei catalog, still apply.

**Switchport placement (logical units):** the ifIndex a bridge port resolves to is not always the switchport. Pre-ELS Junos keys `dot1dBasePortIfIndex` by the logical unit (`xe-0/0/17.0`, `ae8.0`), so the membership belongs to the port that unit runs on — which is where a NETCONF discovery of the same device puts it, and where NetBox models `mode` / `untagged_vlan` / `tagged_vlans`. A unit is therefore resolved back to its port by name, and the unit itself is left without switchport configuration. Aggregates are switchports too, so `ae8.0` resolves onto `ae8`. One port carrying several bridging units (flexible VLAN tagging) gets their combination: every unit's tagged VLANs, and the trunkiest mode any of them reported — where one of them is a trunk carrying everything, the port is `tagged-all` with no VLAN list, since the wildcard already covers whatever the others named; units contradicting each other on the untagged VLAN settle nothing, so that assignment is dropped and only what they agree on is kept. When the port is not in the walk, or its name matches more than one interface (a stack repeating a management-port name), the unit keeps the configuration rather than binding it to a guess. Platforms whose bridge ports are already the ports themselves — Cisco, Arista, Junos ELS — have nothing to resolve and are unaffected.

Only a **logical** interface hands its configuration over, and the device decides which those are through `ifType` rather than the name: a channelized lane (Aruba CX `1/1/11:3`) and a GPON ONU port (BDCOM `GPON0/2:1`) both parse as children of an interface that is in the walk, yet each is a switchport in its own right and keeps what the device reported for it. An interface the walk carries no `ifType` for is left alone for the same reason.

**Interface type of colon-named ports.** A name that parses as a child is typed `virtual` when the separator is a dot, because platforms commonly publish a unit carrying the ifType of the port it runs on. A port with a dot in its name, such as `1.1`, is typed from its `ifType` instead; see [how the two are told apart](./interface.md#0-subinterface-detection-highest-priority---structural). The colon is not that separator: it also names channelized lanes (Aruba CX `1/1/11:1`, Extreme SLX `Ethernet 0/54:1`), ONU ports (BDCOM `GPON0/2:1`), management ports (Junos `re0:mgmt-0`) and, on some platforms, ports whose name is a MAC address. For those the reported `ifType` decides, so they are emitted as the ports they are. Two relationships follow NetBox's own rules rather than the name: `parent` is assigned only to a `virtual` interface, and a LAG reference only to an interface that is not `virtual` — NetBox refuses both otherwise, and it refuses the whole interface rather than just that field. A LAG reference is also kept off `bridge` and `lag` interfaces, which are not LAG members in practice.

**Existing records are not cleaned up.** Where a previous discovery put `mode` / `untagged_vlan` / `tagged_vlans` on a `.0` interface, those values stay on that interface in NetBox: Diode applies updates with PATCH semantics, so omitting a field never clears it (the same caveat that applies to a switchport converted to a routed interface). After upgrading, the configuration appears on the switchport, and the stale copy on the unit has to be removed by the operator.

**Trunk-allowed-all detection:** trunks are marked `tagged-all` only when the membership-derived allowed set covers the full active 1..4094 range. Q-BRIDGE exposes membership, not the operator's configured intent — so a trunk explicitly configured with `1-4094` and one currently a member of all VLANs look identical at the SNMP layer.

## Modules / ModuleBays

Module / module-bay discovery is **vendor-neutral**: it works on any device that populates `ENTITY-MIB::entPhysicalTable` (RFC 6933) with the standard class hierarchy (`chassis(3)` → `container(5)` → `module(9)`), plus optionally `entAliasMappingTable` for per-port transceiver-to-`ifIndex` linkage. The same code path covers every vendor below, with two exceptions. On fixed-configuration Cisco switches (`sysObjectID` under `1.3.6.1.4.1.9`), the `module(9)` row that stands for the switch's own ports (`… - Fixed Module 0`, no model name, no serial) is not emitted (see [Built-in port modules](./README.md#modules--modulebays)). On Comware devices (`sysObjectID` under `1.3.6.1.4.1.25506`), a module that reports no `entPhysicalModelName`, and that no `modules:` lookup entry names, takes the part number ending its `entPhysicalDescr` as its type name when that last word is shaped like an HPE part number (see [Modules / ModuleBays](./README.md#modules--modulebays)). Emission is gated by the `discover_modules` policy option (`off` / `linecards` / `full`); see the [SNMP discovery README](./README.md#modules--modulebays) for the contract, the three modes, and the current sub-bay rendering trade-off.

| Platform | Status |
|---|---|
| Cisco IOS-XE (Catalyst 9404R / 9407R / 9410R) | Vendor-neutral via ENTITY-MIB — tested |
| Cisco NX-OS (Nexus 9500 modular chassis) | Vendor-neutral via ENTITY-MIB — tested |
| Juniper JunOS (MX / EX modular chassis) | Vendor-neutral via ENTITY-MIB — tested |
| Arista EOS (7280R / 7500R chassis) | Vendor-neutral via ENTITY-MIB — tested |
| Aruba CX (8400 chassis, including empty-bay surfacing) | Vendor-neutral via ENTITY-MIB — tested |
| Nokia SROS (7750 SR / 7250 IXR) | Vendor-neutral via ENTITY-MIB — tested |

Any other vendor that populates `entPhysicalTable` per RFC 6933 will be discovered with no code change; report gaps as a GitHub issue against [orb-agent](https://github.com/netboxlabs/orb-agent/issues).

**PID classifier.** Module rows (`entPhysicalClass = module(9)`) are split into `supervisor` / `linecard` / `transceiver` / `psu` / `fan` types by matching `entPhysicalModelName` (the vendor product ID) against a small set of prefix rules: `SUP*` / `SUPV*` / `SUP\d` → `supervisor`; optic designators → `transceiver`, matched as prefixes on the effective PID: `SFP-` / `SFP+` / `SFP28-` / `SFP56-` / `QSFP-` / `QSFP+` / `QSFP28` / `QSFP56-` / `QDD-` / `OSFP-` / `GLC-` / `X2-` / `CFP-` / `CFP2-` / `XENPAK-` / `XFP-` / `CVR-`, kept in step with the device-discovery backend's list so the two agree on what an optic is; `PSU-` / `PWR-` or `-PWR-` infixes → `psu`; `FAN` / `-FAN-` → `fan`; everything else inside a chassis slot defaults to `linecard`. The prefix rules are shared across all vendors. One further rule applies only to a `module(9)` row that sits inside another module and that would otherwise be a `linecard` (or have no PID at all), so a power supply or fan is never affected: the row is still a `transceiver` when its own `entPhysicalVendorType` is a Cisco transceiver group (CISCO-ENTITY-VENDORTYPE-OID-MIB `cevModule` GBIC, SFP, SFP+, QSFP and similar), or when its own cage, a `container(5)` inside that module, has a Cisco transceiver-cage vendor type or a name containing `transceiver container`. Such a row would otherwise not be emitted at all. A top-level row is typed by its PID alone. PSU and fan modules are recognised so they label correctly in OTLP metrics, but **never** emitted as `Module` entities (counted in `modules_dropped` instead) — the inventory surface in NetBox stays scoped to line cards, supervisors, and transceivers.

### Fixed-port optics

Not every transceiver arrives as a `module(9)` row under a linecard. On fixed-port hardware — and in some per-port cages on modular platforms — the optic itself is published as a `container(5)` row or a `port(10)` row, with no `module(9)` level in between. The module scan widens to those two classes, but only for rows that carry a recognised optic PID (the same prefix list the PID classifier above uses); a bare cage or a port row without one is left alone, so ordinary container and port rows are never mistaken for modules. `entPhysicalClass = module(9)` remains the only class scanned unconditionally.

**Bay naming.** An optic whose bay does not already identify a port is named for the interface it serves rather than for a bare position number. That covers three shapes: an optic with no `module(9)` parent at all; an optic published directly under a linecard, where the nearest container is the linecard's own slot rather than a cage; and an optic under a chassis-rooted module, where no container exists above it and the bay is synthesized from the optic's own row. In each case a position number would name several bays the same — some platforms report a non-positional `entPhysicalParentRelPos` of `-1` for every child — and the duplicate-bay guard would then discard all but one optic. Only a modular optic whose cage sits **below** its own `module(9)` parent keeps the cage's name outright: that cage identifies the port and is never renamed. A fixed-port optic's cage does not take precedence — the interface name is preferred over it, and the cage name is the fallback when no interface can be derived. When nothing nameable is available at all and the bay would otherwise be inherited from an enclosing module's slot, the optic's own `entPhysicalIndex` names the bay instead: it is unattractive but stable across polls and unique on the device, where the inherited name would collide with the module already installed in that slot. The name is taken from an anchored `Xcvr for <iface>` `entPhysicalDescr` — anchored because some platforms publish a "Lane N for Xcvr for `<iface>`" row beneath the same optic, and an unanchored match would emit one bay per lane — or, failing that, from an interface-shaped `entPhysicalName`. Either candidate must contain a digit: one platform names every optic row with the literal token `port`, which would otherwise give every bay on the chassis the same name.

**Optics without a serial.** An optic reporting no serial is still discovered and emitted, in every class. NetBox leaves a module's serial optional and matches `dcim.module` on the module bay it is installed in, never on the serial, so a serial-less module reconciles exactly as a serialled one does: the field is omitted from the payload rather than sent empty, and a later poll updates the same object instead of creating another. Vendors that omit optic serials are common rather than exceptional, and on lower-end switching a blank `entPhysicalSerialNum` is the norm across modules generally, so gating on one would discard a large amount of inventory that reconciles perfectly well. The bay name is what has to be distinct, and that comes from the interface the row names, not from the serial.

**Interface-association limitation.** A fixed-port transceiver — one with no `module(9)` parent — is still emitted as its own `ModuleBay` and `Module`, with model, serial, and the interface-named bay all present. Its owning interface carries a `module=` reference only when `entAliasMappingTable` maps the optic's own row, or a row inside it, to that interface. Without the reference, the visible shape is the same as the documented `iosxr` limitation on the device-discovery side (a transceiver Module emitted without its interface backref), though the cause there is a location-string/interface-name mismatch rather than this routing gap.

**Known false negatives.** The PID prefix list is not exhaustive. It carries the MSA/SFF designators, kept in step with the device-discovery backend's list so an optic is not recognised by one backend and missed by the other. Inside another module, an optic with any part number is still recognised from its own vendor type or its cage (see the PID classifier above). Real transceivers observed in captures whose PID still does not match, and are therefore not recognised as transceivers at top level or where the device reports no such vendor type or cage: `CAB-SFP-SFP-1M`, `SFPP-PC005`, `ABCU-5710RZ-CS5`, `FN-TRAN-SFP+GC`, `10GE SR 300m SFP+`, `10GE LR 10km SFP+`. Each begins with a vendor cable or part designator rather than a standardized transceiver one, so catching them would mean matching on something other than a designator prefix — which would risk claiming a non-optic row and manufacturing a bay that does not exist on the device. That is deferred deliberately; widening the designator list itself is not, and `QDD-` and `CVR-` were added once captures showed them.

**Empty-bay harvest and nested containers.** A `container(5)` row with no `module(9)` or `port(10)` child underneath is harvested as an empty bay in `full` mode (see [Empty bays](./README.md#modules--modulebays) in the SNMP discovery README). That harvest used to mark only a bay's *nearest* `container(5)` ancestor as populated, so a container whose own children are themselves containers — never a module or port leaf directly — was reported as an empty bay even when everything beneath it was fully populated. On two Arista EOS captures this misreported three containers per device — the transceiver, fan-tray, and power-supply slot containers — as empty even though every cage beneath them held a populated module. The rule is now: a container is an empty bay only if nothing beneath it was emitted, implemented by walking up from every populated bay and marking each `container(5)` ancestor in turn. A genuinely empty slot is unaffected: it has no module beneath it at any depth, so it is still correctly reported as an empty bay.
