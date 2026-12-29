// Copyright 2026 NetBox Labs, Inc.

// Package mapping — module_translate.go: Diode entity emission for
// module / module bay (+ ModuleType) entities. The runner's entry point is
// TranslateTargetModules; TranslateModulesWithAlias and TranslateModules are
// thin wrappers for callers that need only the entities and the interface
// map, or carry no alias data.
//
// Emission rules:
//   - "off" mode short-circuits before extraction (zero behaviour change).
//   - "linecards" mode emits chassis-slot modules + their bays only.
//     PSU / Fan are classified for labelling but never emitted as
//     module entities. Transceivers are skipped entirely.
//   - "full" mode adds transceiver sub-bays (device-rooted — see
//     sub-bay reconciler workaround at the emission site) and empty
//     bays, and populates the iface->Module attachment map.
package mapping

import (
	"context"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/metrics"
)

// TranslateModules is a thin wrapper for callers without alias data —
// the iface attachment map will be empty.
func TranslateModules(
	oids ObjectIDValueMap,
	chassisInv *ChassisInventory,
	memberDevices map[int]*diode.Device,
	options *config.Options,
	defaults *config.Defaults,
	logger *slog.Logger,
) ([]diode.Entity, map[string]*diode.Module) {
	return TranslateModulesWithAlias(oids, chassisInv, memberDevices, options, defaults, logger, nil, nil)
}

// ModuleModelLookup names a module type for a vendor-type OID, from an
// operator's modules: lookup entries.
type ModuleModelLookup interface {
	GetModuleModel(vendorTypeOID string) (string, bool)
}

// ModuleTranslation is what module discovery emits for one target.
type ModuleTranslation struct {
	// Entities holds every ModuleBay and Module emitted, in extraction order.
	Entities []diode.Entity
	// IfaceModules links an ifIndex (decimal string) to the module holding
	// the port, in "full" mode; see TranslateModulesWithAlias.
	IfaceModules map[string]*diode.Module
	// Transceivers maps each emitted transceiver to the form factor the part
	// number it is emitted with names: "" for a cage no port rate is typed
	// by, or an optic inside an adapter; see transceiverFormFactor.
	Transceivers map[*diode.Module]string
}

// TranslateTargetModules is TranslateModulesWithAlias, plus the set of
// emitted transceivers, so the runner can type the ports they sit in as
// cages.
func TranslateTargetModules(
	oids ObjectIDValueMap,
	chassisInv *ChassisInventory,
	memberDevices map[int]*diode.Device,
	options *config.Options,
	defaults *config.Defaults,
	logger *slog.Logger,
	aliasMap map[string]string,
	moduleModels ModuleModelLookup,
) ModuleTranslation {
	mode := options.ModuleDiscoveryMode()
	if mode == config.DiscoverModulesOff {
		return ModuleTranslation{}
	}

	inv := extractModuleInventory(oids, logger)
	if len(inv.Modules) == 0 && len(inv.SubModules) == 0 && len(inv.EmptyBays) == 0 {
		return ModuleTranslation{}
	}
	return translateModuleInventory(inv, oids, chassisInv, memberDevices, mode, defaults, logger, aliasMap, moduleModels)
}

// TranslateModulesWithAlias returns the entities and the interface map of
// TranslateTargetModules (entities, ifaceModuleMap):
//   - entities: every ModuleBay + Module emitted, in extraction order.
//   - ifaceModuleMap: in "full" mode, {ifIndex -> *Module} (ifIndex as
//     decimal string) so the runner can attach Interface.Module on
//     physical ports by looking up each Interface's ifIndex. nil in
//     "linecards" mode. ifIndex keying (not ifName) is required: VC/stack
//     members can reuse the same canonical ifName locally and an
//     ifName-keyed map would collapse distinct transceivers.
//
// moduleModels, when not nil, names the type of a module that reports no
// model name (see moduleTypeModel).
//
// Returns (nil, nil) when:
//   - mode == "off"
//   - the ENTITY-MIB walk produced no modules and no bays at all
func TranslateModulesWithAlias(
	oids ObjectIDValueMap,
	chassisInv *ChassisInventory,
	memberDevices map[int]*diode.Device,
	options *config.Options,
	defaults *config.Defaults,
	logger *slog.Logger,
	aliasMap map[string]string,
	moduleModels ModuleModelLookup,
) ([]diode.Entity, map[string]*diode.Module) {
	t := TranslateTargetModules(oids, chassisInv, memberDevices, options, defaults, logger, aliasMap, moduleModels)
	return t.Entities, t.IfaceModules
}

// translateModuleInventory emits the modules and bays of an extracted
// inventory; see TranslateModulesWithAlias.
func translateModuleInventory(
	inv ModuleInventory,
	oids ObjectIDValueMap,
	chassisInv *ChassisInventory,
	memberDevices map[int]*diode.Device,
	mode string,
	defaults *config.Defaults,
	logger *slog.Logger,
	aliasMap map[string]string,
	moduleModels ModuleModelLookup,
) ModuleTranslation {
	naming := moduleNaming{partInDescr: descrCarriesPartNumber(oids), lookup: moduleModels}

	assignMemberID(&inv, chassisInv, oids, logger)

	var entities []diode.Entity
	emittedModules := make(map[string]*diode.Module, len(inv.Modules))
	transceivers := make(map[*diode.Module]string)
	transceiverEnts := map[string]struct{}{}
	for _, m := range inv.Modules {
		if m.Type == ModuleTypeTransceiver {
			transceiverEnts[m.EntIndex] = struct{}{}
		}
	}
	for _, subs := range inv.SubModules {
		for _, m := range subs {
			if m.Type == ModuleTypeTransceiver {
				transceiverEnts[m.EntIndex] = struct{}{}
			}
		}
	}
	// dcim.modulebay's matcher is name+device: two bays sharing a name on
	// one member would merge into one NetBox object, taking their modules
	// with them. Keyed by (MemberID, effective bay name) — MemberID is
	// only populated by assignMemberID above, which is why this guard
	// lives here and not in extractModuleInventory.
	seenTransceiverBays := make(map[transceiverBayKey]string, len(inv.Modules))

	for _, m := range inv.Modules {
		// PSU / Fan are classified for labelling only — never emitted as
		// module entities (mirrors device-discovery PR #419). Nor is a row
		// that is the device's own ports rather than a part.
		if m.Type == ModuleTypePSU || m.Type == ModuleTypeFan || m.Type == ModuleTypeBuiltIn {
			continue
		}
		// A transceiver is full-mode-only. Modular optics are already
		// excluded by the mode gate below because they live in SubModules;
		// a fixed-port optic is a top-level module and needs this.
		if m.Type == ModuleTypeTransceiver && mode != config.DiscoverModulesFull {
			continue
		}
		// assignMemberID stamps MemberID=-1 on entries whose chassis
		// ancestor isn't in the VC member set. Skip — already warn-logged.
		if m.MemberID < 0 {
			continue
		}
		// Resolve the device — and skip entries with no device — BEFORE
		// consulting the duplicate-bay-name guard below. An entry with no
		// device is never emitted regardless of the guard, so it must not
		// claim a bay name: doing so would make a later, legitimate optic
		// with that same effective bay name look like a duplicate and get
		// dropped, even though nothing was ever emitted under that name.
		device := memberDevices[m.MemberID]
		if device == nil {
			logger.Warn("module discovery: no device for member",
				"member", m.MemberID, "ent", m.EntIndex, "model", m.Model)
			continue
		}
		// No capture in the corpus has shown two fixed-port transceivers
		// collide on the same member's bay name, but the merge this
		// guards against is silent and Diode never retracts a wrong
		// value, so refuse rather than risk it. Scoped to transceivers —
		// bay-name collisions among other module types are pre-existing
		// and out of scope here. Skip and warn rather than invent a
		// disambiguated name: a fabricated value would itself become a
		// permanent wrong value.
		if m.Type == ModuleTypeTransceiver {
			key := transceiverBayKey{member: m.MemberID, bay: effectiveBayName(m)}
			if _, dup := seenTransceiverBays[key]; dup {
				logger.Warn("module discovery: duplicate transceiver bay name dropped",
					"bay", key.bay, "ent", m.EntIndex, "member", m.MemberID, "model", m.Model,
					"reason", "dup_bay_name")
				if c := metrics.GetModulesDropped(); c != nil {
					c.Add(context.Background(), 1, metric.WithAttributes(
						attribute.String("reason", "dup_bay_name"),
					))
				}
				continue
			}
			seenTransceiverBays[key] = m.EntIndex
		}
		bay := emitModuleBay(device, m)
		entities = append(entities, bay)
		if c := metrics.GetModuleBaysEmitted(); c != nil {
			c.Add(context.Background(), 1, metric.WithAttributes(
				attribute.String("vendor", vendorFromDevice(device)),
			))
		}
		mod := emitModule(device, bay, m, defaults, naming)
		entities = append(entities, mod)
		if c := metrics.GetModulesEmitted(); c != nil {
			c.Add(context.Background(), 1, metric.WithAttributes(
				attribute.String("vendor", vendorFromDevice(device)),
				attribute.String("type", string(m.Type)),
			))
		}
		emittedModules[m.EntIndex] = mod
		if m.Type == ModuleTypeTransceiver {
			transceivers[mod] = transceiverFormFactor(inv, transceiverEnts, m, mod.GetModuleType().GetModel())
		}
	}

	if mode != config.DiscoverModulesFull {
		// Linecards mode stops here — no transceivers, no empty bays,
		// no iface attachment map.
		return ModuleTranslation{Entities: entities}
	}

	// Full-mode-only: transceiver sub-bays + empty bays + iface routing.
	//
	// Walk EVERY key in inv.SubModules — not just those keyed by
	// top-level inv.Modules entries. Vendors like Juniper nest optics
	// two module-levels below the chassis (Chassis -> FPC -> PIC -> optic),
	// so the optic's parent class=9 (the PIC) is itself a sub-module
	// stored under inv.SubModules[FPC.EntIndex]. Iterating only top-
	// level parents silently dropped those optics. Each transceiver
	// already carries MemberID (stamped by assignMemberID), so device
	// routing remains correct regardless of nesting depth. The
	// emittedModules guard prevents the (theoretical) double-emit if
	// the same EntIndex is reachable via two parents.
	subKeys := make([]string, 0, len(inv.SubModules))
	for k := range inv.SubModules {
		subKeys = append(subKeys, k)
	}
	sort.Strings(subKeys)
	for _, parentIdx := range subKeys {
		for _, tr := range inv.SubModules[parentIdx] {
			if tr.Type != ModuleTypeTransceiver {
				continue
			}
			if tr.MemberID < 0 {
				continue
			}
			if _, dup := emittedModules[tr.EntIndex]; dup {
				continue
			}
			// Resolve the device — and skip entries with no device —
			// BEFORE consulting the duplicate-bay-name guard below, same
			// as the top-level loop above and for the same reason: an
			// entry that is never emitted must not claim a bay name.
			device := memberDevices[tr.MemberID]
			if device == nil {
				logger.Warn("module discovery: no device for transceiver member",
					"member", tr.MemberID, "ent", tr.EntIndex, "model", tr.Model)
				continue
			}
			// Same guard as the top-level loop above, against the SAME
			// seenTransceiverBays map — deliberately shared rather than a
			// second map. The collision domain is (device, bay name)
			// regardless of whether the module is top-level or nested, so
			// a top-level fixed-port bay and a submodule bay sharing a
			// name on the same device collide in NetBox exactly as two
			// submodule bays would; a separate map would miss that
			// cross-tier case. See the top-level guard's comment for why
			// this refuses rather than invents a disambiguated name.
			key := transceiverBayKey{member: tr.MemberID, bay: effectiveBayName(tr)}
			if _, dup := seenTransceiverBays[key]; dup {
				logger.Warn("module discovery: duplicate transceiver bay name dropped",
					"bay", key.bay, "ent", tr.EntIndex, "member", tr.MemberID, "model", tr.Model,
					"reason", "dup_bay_name")
				if c := metrics.GetModulesDropped(); c != nil {
					c.Add(context.Background(), 1, metric.WithAttributes(
						attribute.String("reason", "dup_bay_name"),
					))
				}
				continue
			}
			seenTransceiverBays[key] = tr.EntIndex
			// Sub-bay reconciler workaround (spec §Sub-bay emission
			// workaround): emit transceiver sub-bays DEVICE-ROOTED
			// (no Module=parent_linecard link). Linking the sub-bay to
			// its parent linecard makes the Diode reconciler re-plan
			// the parent inside the sub-bay's changeset and trip
			// dcim_module_module_bay_id_key on apply. Restore the link
			// when the upstream reconciler resolves nested parent-
			// module refs against committed sibling entities.
			subBay := emitModuleBay(device, tr)
			entities = append(entities, subBay)
			if c := metrics.GetModuleBaysEmitted(); c != nil {
				c.Add(context.Background(), 1, metric.WithAttributes(
					attribute.String("vendor", vendorFromDevice(device)),
				))
			}

			mod := emitModule(device, subBay, tr, defaults, naming)
			entities = append(entities, mod)
			if c := metrics.GetModulesEmitted(); c != nil {
				c.Add(context.Background(), 1, metric.WithAttributes(
					attribute.String("vendor", vendorFromDevice(device)),
					attribute.String("type", string(tr.Type)),
				))
			}
			emittedModules[tr.EntIndex] = mod
			transceivers[mod] = transceiverFormFactor(inv, transceiverEnts, tr, mod.GetModuleType().GetModel())
		}
	}

	// Empty bays — class=5 rows with no module or port child and no
	// optic PID of their own (extractModuleInventory's harvest). Bare
	// ModuleBay only; no Module entity.
	for _, b := range inv.EmptyBays {
		if b.MemberID < 0 {
			continue
		}
		device := memberDevices[b.MemberID]
		if device == nil {
			logger.Warn("module discovery: no device for empty bay member",
				"member", b.MemberID, "ent", b.EntIndex, "bay", b.BayName)
			continue
		}
		entities = append(entities, emitModuleBay(device, b))
		if c := metrics.GetModuleBaysEmitted(); c != nil {
			c.Add(context.Background(), 1, metric.WithAttributes(
				attribute.String("vendor", vendorFromDevice(device)),
			))
		}
	}

	return ModuleTranslation{
		Entities:     entities,
		IfaceModules: buildIfaceModuleMap(inv, aliasMap, emittedModules),
		Transceivers: transceivers,
	}
}

// transceiverBayKey is the (member, effective bay name) dedup key used
// by the duplicate-bay-name guard in TranslateModulesWithAlias.
type transceiverBayKey struct {
	member int
	bay    string
}

// effectiveBayName returns the name a ModuleBay will actually carry —
// BayName, falling back to BayPosition, falling back to "Unknown". This
// is the same fallback chain emitModuleBay applies, factored out so the
// duplicate-bay-name guard compares the value Diode will actually see
// rather than the raw (possibly blank) ModuleEntry field.
func effectiveBayName(m ModuleEntry) string {
	if m.BayName != "" {
		return m.BayName
	}
	if m.BayPosition != "" {
		return m.BayPosition
	}
	return "Unknown"
}

// emitModuleBay constructs a ModuleBay entity for a top-level
// (chassis-slot) module. Always carries Device — the chassis device is
// the matching scope for both ModuleBay and Module per Diode docs.
func emitModuleBay(device *diode.Device, m ModuleEntry) *diode.ModuleBay {
	// Bay rows occasionally arrive without a name; effectiveBayName
	// falls back to position, then "Unknown", so we never ship an
	// empty-string required field (Diode rejects "").
	name := effectiveBayName(m)
	bay := &diode.ModuleBay{
		Device: device,
		Name:   &name,
	}
	if m.BayPosition != "" {
		pos := m.BayPosition
		bay.Position = &pos
	}
	return bay
}

// emitModule constructs a Module entity attached to its ModuleBay.
// Carries Device (NetBox matching scope) and a ModuleType built from
// the PID (see moduleTypeModel) + the manufacturer resolved from the
// emitted Device.
// Manufacturer precedence: Device.DeviceType.Manufacturer.Name first
// (so the ModuleType label always matches what NetBox sees on the
// owning device), then the policy-level defaults, finally "Unknown".
// Sharing vendorFromDevice with the metrics path keeps the label and
// the emitted entity identical strings.
func emitModule(device *diode.Device, bay *diode.ModuleBay, m ModuleEntry, defaults *config.Defaults,
	naming moduleNaming,
) *diode.Module {
	model := moduleTypeModel(m, naming)
	mfgName := resolveModuleManufacturer(device, defaults)
	moduleType := &diode.ModuleType{
		Model: &model,
		Manufacturer: &diode.Manufacturer{
			Name: &mfgName,
		},
	}
	mod := &diode.Module{
		Device:     device,
		ModuleBay:  bay,
		ModuleType: moduleType,
	}
	if m.Serial != "" {
		serial := m.Serial
		mod.Serial = &serial
	}
	if m.Description != "" {
		desc := m.Description
		mod.Description = &desc
	}
	return mod
}

// vendorFromDevice resolves the per-device manufacturer name for metric
// attribution. Reads the already-set DeviceType.Manufacturer.Name on the
// emitted Device — that's the same value emitModule uses for the
// ModuleType, so the counter labels stay consistent with what NetBox sees.
// Falls back to "Unknown" on any nil/blank in the chain so a missing
// pointer never produces an empty-string attribute.
func vendorFromDevice(d *diode.Device) string {
	if d == nil || d.DeviceType == nil || d.DeviceType.Manufacturer == nil || d.DeviceType.Manufacturer.Name == nil {
		return "Unknown"
	}
	if name := strings.TrimSpace(*d.DeviceType.Manufacturer.Name); name != "" {
		return name
	}
	return "Unknown"
}

const (
	// ciscoEnterprise is the sysObjectID arc of Cisco devices.
	ciscoEnterprise = ".1.3.6.1.4.1.9."
	// comwareEnterprise is the sysObjectID arc of Comware devices. Their
	// module rows can leave entPhysicalModelName blank and may end
	// entPhysicalDescr with the part number ("... Main Processing Unit JX123A").
	comwareEnterprise = ".1.3.6.1.4.1.25506."
)

// hpePartNumberRe matches an HPE networking part number: J, a letter or a
// digit, three digits and a letter (JX123A, J9123A).
var hpePartNumberRe = regexp.MustCompile(`^J[A-Z0-9][0-9]{3}[A-Z]$`)

// descrCarriesPartNumber reports whether the walked sysObjectID is a
// Comware device's, whose module descriptions may end with the part number.
func descrCarriesPartNumber(oids ObjectIDValueMap) bool {
	return sysObjectIDUnder(oids, comwareEnterprise)
}

// sysObjectIDUnder reports whether the walked sysObjectID sits under arc,
// given with leading and trailing dots.
func sysObjectIDUnder(oids ObjectIDValueMap, arc string) bool {
	v, ok := oids[oidSysObjectIDScalar]
	if !ok {
		return false
	}
	return strings.HasPrefix("."+strings.TrimPrefix(trimSNMPString(v.Value), "."), arc)
}

// descrPartNumber is the part number ending descr, or "" when its last token
// is not shaped like one.
func descrPartNumber(descr string) string {
	fields := strings.Fields(descr)
	if len(fields) == 0 {
		return ""
	}
	if last := fields[len(fields)-1]; hpePartNumberRe.MatchString(last) {
		return last
	}
	return ""
}

// moduleNaming is what a target offers for naming modules that report no
// model name.
type moduleNaming struct {
	partInDescr bool              // descriptions end with the part number (descrCarriesPartNumber)
	lookup      ModuleModelLookup // the operator's modules: entries, or nil
}

// moduleTypeModel names a module's type: its entPhysicalModelName, else the
// operator's modules: entry for its vendor type, else, on a device whose
// descriptions carry it, the part number ending its entPhysicalDescr, else
// its vendor type, as modelOrVendorType does. A reported model name is never
// replaced, because one vendor type often stands for several models.
func moduleTypeModel(m ModuleEntry, naming moduleNaming) string {
	if strings.TrimSpace(m.Model) != "" {
		return modelOrVendorType(m.Model, m.VendorType)
	}
	if naming.lookup != nil {
		if model, ok := naming.lookup.GetModuleModel(m.VendorType); ok {
			return model
		}
	}
	if naming.partInDescr {
		if part := descrPartNumber(m.Description); part != "" {
			return part
		}
	}
	return modelOrVendorType(m.Model, m.VendorType)
}

// modelOrVendorType prefers a non-blank trimmed model, falling back to
// the trimmed vendorType, and finally "Unknown", the same effective PID
// classifyModule reads.
func modelOrVendorType(model, vendorType string) string {
	if v := strings.TrimSpace(model); v != "" {
		return v
	}
	if v := strings.TrimSpace(vendorType); v != "" {
		return v
	}
	return "Unknown"
}

// vendorFromDefaults returns the policy-level device manufacturer or
// "Unknown" when unset. Diode rejects empty strings for required
// Manufacturer.Name.
func vendorFromDefaults(d *config.Defaults) string {
	if d == nil || d.Device.Manufacturer == "" {
		return "Unknown"
	}
	return d.Device.Manufacturer
}

// SpliceModulesAfterDevices inserts moduleEntities into entitiesForTarget
// immediately after the leading run of Device + VirtualChassis entries,
// preserving the Diode ingest ordering contract:
//
//	Device(s) -> ModuleBay + Module -> Interface -> IP -> MAC -> VLAN
//
// TranslateAsStack already partitioned entitiesForTarget into that
// bucket order, but Module entities land in their own bucket — naively
// appending them would leave them at the tail and break the runner's
// Interface.Module attachment (Interfaces would appear before the
// Modules they reference). Find the first non-Device/non-VC index and
// splice moduleEntities there.
//
// Returns entitiesForTarget unchanged when moduleEntities is empty.
func SpliceModulesAfterDevices(entitiesForTarget []diode.Entity, moduleEntities []diode.Entity) []diode.Entity {
	if len(moduleEntities) == 0 {
		return entitiesForTarget
	}
	splice := len(entitiesForTarget)
	for i, e := range entitiesForTarget {
		switch e.(type) {
		case *diode.Device, *diode.VirtualChassis:
			continue
		default:
			splice = i
		}
		if splice < len(entitiesForTarget) {
			break
		}
	}
	merged := make([]diode.Entity, 0, len(entitiesForTarget)+len(moduleEntities))
	merged = append(merged, entitiesForTarget[:splice]...)
	merged = append(merged, moduleEntities...)
	merged = append(merged, entitiesForTarget[splice:]...)
	return merged
}

// resolveModuleManufacturer picks the Manufacturer name to stamp on an
// emitted ModuleType. Precedence:
//  1. The emitted Device's DeviceType.Manufacturer.Name — keeps the
//     ModuleType label identical to the vendor attribute used by the
//     OTLP counters (vendorFromDevice).
//  2. The policy-level defaults.device.manufacturer — fallback for the
//     rare path where the device entity lacks a manufacturer.
//  3. "Unknown" — Diode rejects empty strings on this required field.
func resolveModuleManufacturer(device *diode.Device, defaults *config.Defaults) string {
	if v := vendorFromDevice(device); v != "Unknown" {
		return v
	}
	return vendorFromDefaults(defaults)
}
