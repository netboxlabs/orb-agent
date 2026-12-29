// Copyright 2026 NetBox Labs, Inc.

package mapping

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

func testOpticLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, nil))
}

// TestOpticDiscovery_LaneRowsNotEmittedAsModules asserts the per-lane
// sub-entities published beneath each optic are not modules or submodules.
// Every class-9 row on this platform is such a lane; the optics themselves
// are the class-5 containers, covered separately by
// TestOpticDiscovery_ContainerShapeEmitted.
func TestOpticDiscovery_LaneRowsNotEmittedAsModules(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(fixedPortLaneShapeFixture()), testOpticLogger())

	laneIdxs := []string{"100301210", "100302210", "100303210"}
	for _, m := range inv.Modules {
		assert.NotContains(t, laneIdxs, m.EntIndex, "lane row emitted as a module")
	}
	for _, subs := range inv.SubModules {
		for _, m := range subs {
			assert.NotContains(t, laneIdxs, m.EntIndex, "lane row emitted as a submodule")
		}
	}
}

// TestOpticDiscovery_OpticRowsNeverHarvestedAsEmptyBays asserts an optic row
// is never emitted as a bare bay. It is inventory in its own right, and the
// harvest drops the model and serial while naming the bay from the optic's
// own position — which is identical across every port on these platforms.
// On both fixtures every cage and the slot container above it are populated,
// so the expected outcome is that the harvest produces nothing at all — a
// stronger statement than "the optic indices specifically are absent", which
// per-index checks below also confirm.
//
// This must hold on both shapes: one has a lane child beneath every optic,
// the other beneath almost none, and suppressing lanes is what exposes the
// first shape to the harvest in the first place.
func TestOpticDiscovery_OpticRowsNeverHarvestedAsEmptyBays(t *testing.T) {
	opticIdxs := []string{"100301100", "100302100", "100303100"}

	for name, fixture := range map[string][]fixtureRow{
		"lane shape":    fixedPortLaneShapeFixture(),
		"harvest shape": fixedPortHarvestShapeFixture(),
	} {
		t.Run(name, func(t *testing.T) {
			inv := extractModuleInventory(buildOIDs(fixture), testOpticLogger())
			assert.Empty(t, inv.EmptyBays,
				"every cage and its slot container are populated; the harvest should produce nothing")
			for _, b := range inv.EmptyBays {
				assert.NotContains(t, opticIdxs, b.EntIndex,
					"optic row %s emitted as an empty bay", b.EntIndex)
			}
		})
	}
}

// TestOpticDiscovery_ContainerOfContainersNotHarvestedAsEmptyBay asserts a
// class-5 container whose own children are themselves class-5 containers
// (the per-port cages, never a class-9/10 leaf directly) is not harvested
// as an empty bay when something beneath it was emitted. Without upward
// propagation, bayHasChild only marks the nearest bay — the cage — so the
// slot container that holds all three cages would look empty even though
// every cage beneath it holds a populated, serialed optic. Every cage on
// this fixture is populated, so the expected outcome is no empty bays at
// all, not merely the absence of the slot container specifically.
func TestOpticDiscovery_ContainerOfContainersNotHarvestedAsEmptyBay(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(fixedPortLaneShapeFixture()), testOpticLogger())

	assert.Empty(t, inv.EmptyBays,
		"every cage beneath the slot container is populated; the harvest should produce nothing")
	for _, b := range inv.EmptyBays {
		assert.NotEqual(t, "1100300000", b.EntIndex,
			"the populated slot container must not be harvested as an empty bay")
	}
}

// TestOpticDiscovery_ContainerShapeEmitted asserts a class-5 row carrying an
// optic PID is discovered as a transceiver rather than ignored.
func TestOpticDiscovery_ContainerShapeEmitted(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(fixedPortLaneShapeFixture()), testOpticLogger())

	require.Len(t, inv.Modules, 3, "one module per optic")
	for _, m := range inv.Modules {
		assert.Equal(t, ModuleTypeTransceiver, m.Type)
		assert.Equal(t, "SFP-10GLR-31", m.Model)
		assert.NotEmpty(t, m.Serial, "the optic's own serial must survive")
	}
}

// TestOpticDiscovery_ModularPortShapeNestsUnderLinecard asserts a class-10
// optic inside a linecard nests as a submodule with the bay taken from its
// real cage. It must not become a device-rooted bay.
func TestOpticDiscovery_ModularPortShapeNestsUnderLinecard(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(modularPortOpticFixture()), testOpticLogger())

	subs := inv.SubModules["2000"]
	require.Len(t, subs, 1, "exactly one optic nests under the linecard")
	assert.Equal(t, ModuleTypeTransceiver, subs[0].Type)
	assert.Equal(t, "SFP-10G-AOC2M", subs[0].Model)
	assert.Equal(t, "Te2/0/1 Container", subs[0].BayName,
		"bay comes from the optic's real class-5 cage")

	// The prefix list does not match this PID even though it is a real
	// transceiver. Pinning it makes any future prefix change a visible
	// decision rather than a surprise.
	for _, m := range subs {
		assert.NotEqual(t, "ABCU-5710RZ-CS5", m.Model)
	}
	// The linecard itself is legitimately device-rooted; the optic must
	// not be — no transceiver belongs in the top-level list.
	for _, m := range inv.Modules {
		assert.NotEqual(t, ModuleTypeTransceiver, m.Type, "no optic here is device-rooted")
	}
}

// TestOpticDiscovery_NonOpticContainersStayIgnored is the discriminator for
// the widening: PID-less class-5 cages must not become modules.
func TestOpticDiscovery_NonOpticContainersStayIgnored(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(chassis9404RWithTransceiversFixture()), testOpticLogger())

	require.Len(t, inv.Modules, 2, "supervisor and linecard only")
	for _, m := range inv.Modules {
		assert.NotEqual(t, "Slot 1", m.Name)
		assert.NotEqual(t, "Slot 2", m.Name)
		assert.NotEqual(t, "TenGigabitEthernet2/0/1", m.Name)
	}
}

// TestOpticDiscovery_BayNamedForServedInterface asserts a fixed-port optic's
// bay is named for the interface the row itself names. Without it the bay is
// the cage's bare position number, which does not identify the port.
func TestOpticDiscovery_BayNamedForServedInterface(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(fixedPortLaneShapeFixture()), testOpticLogger())

	require.Len(t, inv.Modules, 3)
	bays := make(map[string]bool, 3)
	for _, m := range inv.Modules {
		bays[m.BayName] = true
	}
	for _, want := range []string{"Ethernet1", "Ethernet2", "Ethernet3"} {
		assert.True(t, bays[want], "expected a bay named %s", want)
	}
}

// TestOpticDiscovery_LaneDescrNeverNamesABay pins the anchoring. A lane row
// descr contains "Xcvr for Ethernet1" as a substring, and an unanchored
// match would emit one bay per lane for a single physical optic.
func TestOpticDiscovery_LaneDescrNeverNamesABay(t *testing.T) {
	assert.Equal(t, "Ethernet1", servedInterface("", "Xcvr for Ethernet1", ""))
	assert.Empty(t, servedInterface("", "Lane 0 for Xcvr for Ethernet1", ""))
	assert.Empty(t, servedInterface("", "Xcvr Slot 1", ""))
}

// TestOpticDiscovery_NonInterfaceNameRejected pins the digit requirement.
// One platform names every optic row with the literal token "port";
// accepting it would name every bay on the chassis identically and merge
// them into one object.
func TestOpticDiscovery_NonInterfaceNameRejected(t *testing.T) {
	assert.Empty(t, servedInterface("port", "", ""))
	assert.Empty(t, servedInterface("SFP cage", "", ""))
	assert.Equal(t, "Ethernet0", servedInterface("Ethernet0", "", ""))
}

// TestOpticDiscovery_NameEqualToOwnPIDRejected pins Fix 2: a name-derived
// candidate that is really the row's own transceiver part number, not an
// interface, must be rejected — compared case-insensitively, since vendors
// are not consistent about PID casing.
func TestOpticDiscovery_NameEqualToOwnPIDRejected(t *testing.T) {
	assert.Empty(t, servedInterface("SFP-10G-LR", "", "SFP-10G-LR"))
	assert.Empty(t, servedInterface("sfp-10g-lr", "", "SFP-10G-LR"), "case-insensitive")
	assert.Equal(t, "Ethernet1", servedInterface("Ethernet1", "", "SFP-10G-LR"),
		"a real interface name must still be accepted")
}

// TestOpticDiscovery_StackedMembersKeepDistinctBays asserts that when two
// stack members each report an optic at the same position, all four bays
// survive. They are distinct NetBox objects because each carries its own
// Device; the extractor must not collapse them, and the literal token
// "port" must never become a bay name.
func TestOpticDiscovery_StackedMembersKeepDistinctBays(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(stackedPortOpticFixture()), testOpticLogger())

	var count int
	for _, subs := range inv.SubModules {
		for _, m := range subs {
			count++
			assert.NotEqual(t, "port", m.BayName, "the literal token must never name a bay")
		}
	}
	assert.Equal(t, 4, count, "two optics on each of two members")
}

// TestOpticDiscovery_SerialFreeOpticsEmittedWithDistinctBays covers the shape
// a real capture publishes 25 times: class-10 optics directly under the
// chassis, no serial, relPos -1 on every row. A blank serial is no reason to
// drop them — dcim.module matches on its bay, not on serial. relPos would name
// every bay "Slot -1", but the bay-naming rule runs first and each row names
// its own interface, so the bays are distinct and nothing collides.
func TestOpticDiscovery_SerialFreeOpticsEmittedWithDistinctBays(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(serialFreePortOpticFixture()), testOpticLogger())

	require.Len(t, inv.Modules, 3, "a blank serial must not cost an optic its module")

	seen := make(map[string]string, len(inv.Modules))
	for _, m := range inv.Modules {
		assert.Equal(t, ModuleTypeTransceiver, m.Type)
		assert.Empty(t, m.Serial, "the serial really is absent in this capture")
		assert.Equal(t, m.Name, m.BayName, "named for the interface the row names")
		assert.NotEqual(t, "Slot -1", m.BayName, "relPos must not name the bay here")
		if prev, dup := seen[m.BayName]; dup {
			t.Fatalf("bay %q shared by ent %s and ent %s", m.BayName, prev, m.EntIndex)
		}
		seen[m.BayName] = m.EntIndex
	}
	assert.Len(t, seen, 3, "three optics, three distinct bays")
}

// TestOpticDiscovery_SerialFreeCagedOpticClaimsItsCage asserts a class-5 optic
// with no serial is emitted and takes its cage with it. The cage holds a module
// once the optic is emitted, so it must not also surface as an empty bay — that
// would double-count one physical slot.
func TestOpticDiscovery_SerialFreeCagedOpticClaimsItsCage(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(serialFreeCagedOpticFixture()), testOpticLogger())

	require.Len(t, inv.Modules, 1, "the serial-free optic is emitted")
	assert.Equal(t, ModuleTypeTransceiver, inv.Modules[0].Type)
	assert.Equal(t, "Ethernet1", inv.Modules[0].BayName, "named from the descr's served interface")
	assert.Empty(t, inv.Modules[0].Serial)
	assert.Empty(t, inv.EmptyBays, "the cage now holds a module, so it is not an empty bay")
}

// TestOpticDiscovery_SerialFreeCagedPortOpticEmitted covers the class-10-in-a-
// cage shape real captures show, with the serial blank. The optic is emitted and
// named for its interface. The cage produces no bay of its own, empty or
// otherwise, because containerHasPortChild suppresses a container whose child is
// a port row — that suppression is unrelated to the serial.
func TestOpticDiscovery_SerialFreeCagedPortOpticEmitted(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(serialFreeCagedPortOpticFixture()), testOpticLogger())

	require.Len(t, inv.Modules, 1, "the serial-free optic is emitted")
	assert.Equal(t, ModuleTypeTransceiver, inv.Modules[0].Type)
	assert.Equal(t, "TenGigabitEthernet1/0/1", inv.Modules[0].BayName)
	assert.Empty(t, inv.Modules[0].Serial)
	assert.Empty(t, inv.EmptyBays, "containerHasPortChild suppresses the cage")
}

// TestOpticDiscovery_ClassNineSerialFreeOpticStillEmitted pins the oldest of
// the blank-serial shapes: a class-9 optic beneath a linecard, discoverable
// since before the container/port scan was widened. It asserts full emission
// rather than mere absence-of-drop — the transceiver surfaces as a submodule
// ModuleBay + Module with Serial left unset, which is what emitModule's
// tolerance of a blank Serial is for.
func TestOpticDiscovery_ClassNineSerialFreeOpticStillEmitted(t *testing.T) {
	logger := testOpticLogger()

	oids := buildOIDs(serialFreeModuleOpticFixture())
	dev := &diode.Device{Name: strPtr("test-router")}
	memberDevices := map[int]*diode.Device{0: dev}

	entities, _ := TranslateModules(oids, nil, memberDevices, modeFull(), nil, logger)

	var transceiverMod *diode.Module
	for _, e := range entities {
		m, ok := e.(*diode.Module)
		if !ok || m.ModuleType == nil || m.ModuleType.Model == nil {
			continue
		}
		if *m.ModuleType.Model == "GLC-LH-SMD" {
			transceiverMod = m
		}
	}
	require.NotNil(t, transceiverMod, "the class-9 serial-free optic must still be emitted")
	require.NotNil(t, transceiverMod.ModuleBay, "the transceiver must carry its submodule bay")
	assert.Nil(t, transceiverMod.Serial, "serial stays unset, matching emitModule's existing tolerance")
}

// TestOpticDiscovery_LinecardsModeEmitsNoFixedPortOptic asserts a fixed-port
// optic stays out of linecards mode. A modular optic is already excluded by
// the full-mode gate because it lives in SubModules; a fixed-port optic is a
// top-level module and needs its own exclusion.
func TestOpticDiscovery_LinecardsModeEmitsNoFixedPortOptic(t *testing.T) {
	oids := buildOIDs(fixedPortLaneShapeFixture())
	dev := &diode.Device{Name: strPtr("test-switch")}
	memberDevices := map[int]*diode.Device{0: dev}

	entities, _ := TranslateModules(oids, nil, memberDevices, modeLinecards(), nil, testOpticLogger())

	for _, e := range entities {
		mod, ok := e.(*diode.Module)
		if !ok || mod.ModuleType == nil || mod.ModuleType.Model == nil {
			continue
		}
		assert.NotEqual(t, "SFP-10GLR-31", *mod.ModuleType.Model,
			"linecards mode must not emit a transceiver")
	}
}

// TestOpticDiscovery_FullModeEmitsInterfaceNamedBays asserts the emitted
// payload carries exactly one bay per optic, named for the interface it
// serves, each with its own serial. Asserting the exact set — rather than
// each wanted name plus a denylist of broken values — pins the whole
// outcome in one assertion: no container bay, no bare-number bay, no
// "Unknown" placeholder, regardless of what position value the container
// happens to report.
func TestOpticDiscovery_FullModeEmitsInterfaceNamedBays(t *testing.T) {
	oids := buildOIDs(fixedPortLaneShapeFixture())
	dev := &diode.Device{Name: strPtr("test-switch")}
	memberDevices := map[int]*diode.Device{0: dev}

	entities, _ := TranslateModules(oids, nil, memberDevices, modeFull(), nil, testOpticLogger())

	var bayNames []string
	serials := make(map[string]bool)
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.ModuleBay:
			require.NotNil(t, v.Name)
			bayNames = append(bayNames, *v.Name)
		case *diode.Module:
			if v.Serial != nil && *v.Serial != "" {
				serials[*v.Serial] = true
			}
		}
	}

	assert.ElementsMatch(t, []string{"Ethernet1", "Ethernet2", "Ethernet3"}, bayNames,
		"expected exactly one bay per optic, named for its served interface")
	assert.Len(t, serials, 3, "each optic contributes its own serial")
}

// TestOpticDiscovery_DuplicateBayNameDropped asserts the defensive guard
// against two module bays merging on one device: dcim.modulebay matches on
// name+device, so two transceivers landing on the same member with the same
// effective bay name must not both be emitted. The second is skipped and
// warned about — never merged, and never given a fabricated disambiguated
// name, since inventing one would itself become a permanent wrong value.
func TestOpticDiscovery_DuplicateBayNameDropped(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	oids := buildOIDs(duplicateBayNameOpticFixture())
	dev := &diode.Device{Name: strPtr("test-switch")}
	memberDevices := map[int]*diode.Device{0: dev}

	entities, _ := TranslateModules(oids, nil, memberDevices, modeFull(), nil, logger)

	var bayNames []string
	var serials []string
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.ModuleBay:
			require.NotNil(t, v.Name)
			bayNames = append(bayNames, *v.Name)
		case *diode.Module:
			if v.Serial != nil {
				serials = append(serials, *v.Serial)
			}
		}
	}

	assert.Equal(t, []string{"Unknown"}, bayNames, "only the first-seen bay may survive")
	assert.Equal(t, []string{"SYNSER0001A"}, serials, "the colliding second optic must not be emitted")
	assert.Contains(t, buf.String(), "duplicate transceiver bay name dropped")
	assert.Contains(t, buf.String(), "bay=Unknown")
	assert.Contains(t, buf.String(), "ent=11")
	assert.Contains(t, buf.String(), "member=0")
	assert.Contains(t, buf.String(), "model=SFP-10G-LR")
	assert.Contains(t, buf.String(), "reason=dup_bay_name")
}

// TestOpticDiscovery_NoDeviceMemberNeverPoisonsBayNameGuard pins the guard
// ordering fix: the device lookup must run BEFORE the duplicate-bay-name
// guard, not after. Reuses duplicateBayNameOpticFixture's two same-member,
// same-effective-bay-name ("Unknown") optics, but with an empty
// memberDevices map so BOTH lack a device — neither can ever be emitted,
// with or without the fix, because dcim.modulebay's matcher is
// (device, bay name) and the guard's key is (member, bay): two entries
// can only collide in the map if they share a member, and sharing a
// member means they share the exact same memberDevices[member] lookup, so
// one cannot have a device while the other does not. What the ordering
// DOES change is which reason each entry is dropped for. With the guard
// running first (pre-fix), the first optic still claims the bay-name key
// before its own nil-device check drops it, so the second optic — which
// was always going to be dropped for lacking a device too — instead gets
// misreported as a "duplicate transceiver bay name dropped", burying the
// real cause and polluting the guard's map with an entry nothing was ever
// emitted under. With the device check first (post-fix), neither entry
// ever touches the map, and both are reported for their real, correct
// reason.
func TestOpticDiscovery_NoDeviceMemberNeverPoisonsBayNameGuard(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	oids := buildOIDs(duplicateBayNameOpticFixture())
	memberDevices := map[int]*diode.Device{} // member 0 has no device at all

	entities, _ := TranslateModules(oids, nil, memberDevices, modeFull(), nil, logger)

	assert.Empty(t, entities, "neither optic has a device to emit under")
	assert.NotContains(t, buf.String(), "duplicate transceiver bay name dropped",
		"an entry that will never be emitted must not claim the bay name and misreport the next one as a duplicate")
	assert.NotContains(t, buf.String(), "reason=dup_bay_name")
	// Both entries must be reported for the real reason instead.
	assert.Contains(t, buf.String(), "no device for member")
	assert.Contains(t, buf.String(), "ent=10")
	assert.Contains(t, buf.String(), "ent=11")
}

// TestOpticDiscovery_ModularDuplicateBayNameDropped asserts the
// duplicate-bay-name guard also covers the full-mode-only submodule loop:
// two modular optics under separate linecards whose port cages happen to
// share the same name must not both be emitted. Only the first-seen
// survives; the second is skipped and warned about, exactly like the
// top-level guard.
func TestOpticDiscovery_ModularDuplicateBayNameDropped(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	oids := buildOIDs(duplicateModularBayNameOpticFixture())
	dev := &diode.Device{Name: strPtr("test-switch")}
	memberDevices := map[int]*diode.Device{0: dev}

	entities, _ := TranslateModules(oids, nil, memberDevices, modeFull(), nil, logger)

	var bayNames []string
	var serials []string
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.ModuleBay:
			require.NotNil(t, v.Name)
			bayNames = append(bayNames, *v.Name)
		case *diode.Module:
			if v.Serial != nil {
				serials = append(serials, *v.Serial)
			}
		}
	}

	var collidingBayCount int
	for _, n := range bayNames {
		if n == "Te1/0/1 Container" {
			collidingBayCount++
		}
	}
	assert.Equal(t, 1, collidingBayCount, "only the first-seen colliding bay may survive")
	assert.Contains(t, serials, "SYNLCA0001", "linecard A must still be emitted")
	assert.Contains(t, serials, "SYNLCB0001", "linecard B must still be emitted")
	assert.Contains(t, serials, "SYNSERBAYA", "the first-seen optic must be emitted")
	assert.NotContains(t, serials, "SYNSERBAYB", "the colliding second optic must not be emitted")
	assert.Contains(t, buf.String(), "duplicate transceiver bay name dropped")
	assert.Contains(t, buf.String(), `bay="Te1/0/1 Container"`)
	assert.Contains(t, buf.String(), "ent=202")
	assert.Contains(t, buf.String(), "member=0")
	assert.Contains(t, buf.String(), "model=SFP-10G-LR")
	assert.Contains(t, buf.String(), "reason=dup_bay_name")
}

// TestOpticDiscovery_CrossTierDuplicateBayNameDropped is the design-point
// test: it only passes because the top-level and submodule loops share ONE
// seenTransceiverBays map. A top-level fixed-port optic's bay resolves to
// "Ethernet1" via servedInterface; a modular optic nested under a separate
// linecard sits in a port cage literally named "Ethernet1". A per-loop map
// would let both survive as two ModuleBay("Ethernet1") objects on the same
// device — the exact merge-in-NetBox scenario the guard exists to prevent.
func TestOpticDiscovery_CrossTierDuplicateBayNameDropped(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	oids := buildOIDs(crossTierDuplicateBayNameOpticFixture())
	dev := &diode.Device{Name: strPtr("test-switch")}
	memberDevices := map[int]*diode.Device{0: dev}

	entities, _ := TranslateModules(oids, nil, memberDevices, modeFull(), nil, logger)

	var bayNames []string
	var serials []string
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.ModuleBay:
			require.NotNil(t, v.Name)
			bayNames = append(bayNames, *v.Name)
		case *diode.Module:
			if v.Serial != nil {
				serials = append(serials, *v.Serial)
			}
		}
	}

	var collidingBayCount int
	for _, n := range bayNames {
		if n == "Ethernet1" {
			collidingBayCount++
		}
	}
	assert.Equal(t, 1, collidingBayCount,
		"only one Ethernet1 bay may survive across the top-level and submodule tiers")
	assert.Contains(t, serials, "SYNSERTOP1", "the top-level fixed-port optic must win (seen first)")
	assert.NotContains(t, serials, "SYNSERSUB1", "the colliding modular optic must not be emitted")
	assert.Contains(t, buf.String(), "duplicate transceiver bay name dropped")
	assert.Contains(t, buf.String(), "bay=Ethernet1")
	assert.Contains(t, buf.String(), "ent=202")
	assert.Contains(t, buf.String(), "member=0")
	assert.Contains(t, buf.String(), "model=SFP-10G-LR")
	assert.Contains(t, buf.String(), "reason=dup_bay_name")
}

// TestOpticDiscovery_NameEqualToOwnPIDFallsBackToCageName pins Fix 2 at the
// extraction level: entPhysicalName equal to the optic's own effective PID
// must not become an interface-shaped bay name. With the descr naming no
// interface either, the bay must fall back to the cage-derived name
// instead of adopting the PID.
func TestOpticDiscovery_NameEqualToOwnPIDFallsBackToCageName(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(opticNameEqualsOwnPIDOpticFixture()), testOpticLogger())

	require.Len(t, inv.Modules, 1)
	assert.Equal(t, "Te1/0/1 Container", inv.Modules[0].BayName,
		"the bay must fall back to the cage-derived name")
	assert.NotEqual(t, "SFP-10G-LR", inv.Modules[0].BayName,
		"the optic's own PID must never become the bay name")
}

// TestOpticDiscovery_CagelessLinecardOpticsGetDistinctBays pins the boundary
// between an optic's own cage and its module's slot. walkParents takes the
// nearest container and the nearest module independently, so for an optic with
// no cage it returns the container above the module — the linecard's slot.
// Naming every optic on the card after that one slot collides with the
// linecard's own bay and loses all but the first to the duplicate-bay guard.
func TestOpticDiscovery_CagelessLinecardOpticsGetDistinctBays(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(cagelessLinecardOpticsFixture()), testOpticLogger())

	subs := inv.SubModules["2000"]
	require.Len(t, subs, 3, "all three cageless optics nest under the linecard")

	var lcBay string
	for _, m := range inv.Modules {
		if m.Type == ModuleTypeLinecard {
			lcBay = m.BayName
		}
	}
	require.Equal(t, "Slot 2", lcBay, "the linecard keeps its slot-derived bay")

	seen := make(map[string]string, len(subs))
	for _, m := range subs {
		assert.Equal(t, ModuleTypeTransceiver, m.Type)
		assert.Equal(t, m.Name, m.BayName,
			"a cageless optic is named for the interface its row names")
		assert.NotEqual(t, lcBay, m.BayName,
			"an optic must never borrow its linecard's bay")
		if prev, dup := seen[m.BayName]; dup {
			t.Fatalf("bay %q shared by ent %s and ent %s: the duplicate-bay guard would drop one",
				m.BayName, prev, m.EntIndex)
		}
		seen[m.BayName] = m.EntIndex
	}
	assert.Len(t, seen, 3, "three optics, three distinct bays")
}

// TestOpticDiscovery_PIDPrefixesMatchDeviceDiscovery pins the optic PID
// designators. The set is MSA/SFF standardized, so it is shared with
// device-discovery's _OPTIC_PREFIXES; an optic recognised by one backend and
// not the other would make a device's inventory depend on which backend
// discovered it. Asserting the set explicitly means widening or narrowing it
// is a deliberate edit here, not a silent drift from the other backend.
func TestOpticDiscovery_PIDPrefixesMatchDeviceDiscovery(t *testing.T) {
	want := []string{
		"SFP-", "SFP+", "SFP28-", "SFP56-",
		"QSFP-", "QSFP+", "QSFP28", "QSFP56-",
		"QDD-", "OSFP-",
		"GLC-", "X2-", "CFP-", "CFP2-", "XENPAK-", "XFP-", "CVR-",
	}
	assert.ElementsMatch(t, want, opticPIDPrefixes,
		"keep in step with device-discovery custom_napalm/_modules.py _OPTIC_PREFIXES; "+
			"QSFP-DD is intentionally absent because QSFP- subsumes it")
}

func TestOpticDiscovery_OpticPIDRecognition(t *testing.T) {
	optics := []string{
		// Transcribed from captures that the previous seven-prefix set missed:
		// iosxe_c9400x-svl and iosxe_c9500x-svl, the StackWise Virtual pairs
		// this discovery path exists to serve.
		"QDD-400G-CU1M",
		"CVR-QSFP-SFP10G",
		// One per newly added designator.
		"SFP+10G-LR", "SFP28-25G-SR", "SFP56-50G-SR",
		"QSFP+40G-SR4", "QSFP28-100G-LR4", "QSFP56-200G-SR4",
		"OSFP-800G-DR8", "CFP2-100G-LR4",
		// Already recognised before; kept so a reordering cannot lose them.
		"SFP-10G-LR", "QSFP-100G-SR4", "GLC-LH-SMD",
		"X2-10GB-LR", "CFP-100G-LR4", "XENPAK-10GB-LR", "XFP-10G-MM-SR",
	}
	for _, pid := range optics {
		assert.True(t, isOpticPID(pid, ""), "%s should be recognised as an optic", pid)
		// vendorType carries the PID when model is blank.
		assert.True(t, isOpticPID("", pid), "%s should be recognised via vendorType", pid)
		assert.True(t, isOpticPID(strings.ToLower(pid), ""), "%s should match case-insensitively", pid)
	}

	notOptics := []string{
		"C9400-LC-48UX", "C9400-SUP-1", "C9404R", "PWR-C4-950WAC-R",
		"FAN-T1-R", "OS6350-P24", "STACK-T1-50CM", "",
		// Near-misses: a shared leading substring must not be enough.
		"SFPX-99", "QSFPX-99", "GLCX-1", "CVRX-1",
	}
	for _, pid := range notOptics {
		assert.False(t, isOpticPID(pid, ""), "%q must not be taken for an optic", pid)
	}
}

// TestOpticDiscovery_ChassisRootedModuleOpticsGetDistinctBays covers the second
// cageless shape. An optic under a chassis-rooted module has no container above
// it, so its bay is synthesized from its own row and named for ParentRel.
// bayBelowModule answers true for that bay — but only because the optic is
// trivially beneath its own parent, not because a cage exists — so the interface
// name has to be applied on the strength of the bay being synthesized. Platforms
// that report a non-positional ParentRel for every child would otherwise give
// every optic the same bay name and lose all but one to the duplicate-bay guard.
func TestOpticDiscovery_ChassisRootedModuleOpticsGetDistinctBays(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(chassisRootedModuleOpticsFixture()), testOpticLogger())

	subs := inv.SubModules["1"]
	require.Len(t, subs, 3, "all three optics nest under the chassis-rooted module")

	seen := make(map[string]string, len(subs))
	for _, m := range subs {
		assert.Equal(t, ModuleTypeTransceiver, m.Type)
		assert.Equal(t, m.Name, m.BayName, "named for the interface the row names")
		assert.NotEqual(t, "Slot -1", m.BayName, "a non-positional ParentRel must not name the bay")
		if prev, dup := seen[m.BayName]; dup {
			t.Fatalf("bay %q shared by ent %s and ent %s: the duplicate-bay guard would drop one",
				m.BayName, prev, m.EntIndex)
		}
		seen[m.BayName] = m.EntIndex
	}
	assert.Len(t, seen, 3, "three optics, three distinct bays")
}

// TestOpticDiscovery_ProductLabelNameRejected pins the near-miss of the
// exact-PID rule. A vendor may put a generic product label in entPhysicalName
// while entPhysicalModelName carries the specific part number, so the label
// does not equal the effective PID and equality alone lets it through. Every
// optic of that type would then take the same bay name and all but one would be
// lost to the duplicate-bay guard.
func TestOpticDiscovery_ProductLabelNameRejected(t *testing.T) {
	// Generic label in Name, specific part number in Model: not equal, so only
	// the designator prefix distinguishes them.
	assert.Equal(t, "", servedInterface("SFP-10G-LR", "", "SFP-10GLR-31"),
		"a transceiver product label must not be taken for an interface")

	for _, label := range []string{
		"SFP-10G-LR", "QSFP28-100G-SR4", "QDD-400G-DR4-S", "CVR-QSFP-SFP10G",
		"GLC-LH-SMD", "XFP-10G-MM-SR", "OSFP-800G-DR8",
	} {
		assert.False(t, ifaceShaped(label, "SOME-OTHER-PID"),
			"%s names a transceiver, not a port", label)
	}

	// Real interface names must survive: none begins with a designator.
	for _, iface := range []string{
		"Ethernet1", "TenGigabitEthernet2/0/1", "Te1/0/1", "xe-0/0/0",
		"FourHundredGigE1/0/31", "1/1/c2/1", "Port1", "HundredGigE2/3/0/6-qsa",
	} {
		assert.True(t, ifaceShaped(iface, "SFP-10G-LR"),
			"%s is a port name and must be accepted", iface)
	}
}

// TestOpticDiscovery_UnnameableCagelessOpticNeverTakesTheLinecardBay pins the
// gap the duplicate-bay guard cannot cover. The guard is scoped to transceivers,
// so a linecard's own bay is never registered in it; an optic that inherited
// that bay name would be emitted into it and contest the linecard's module,
// with only later optics dropped. A cageless optic that names no interface must
// therefore never keep the inherited name.
func TestOpticDiscovery_UnnameableCagelessOpticNeverTakesTheLinecardBay(t *testing.T) {
	inv := extractModuleInventory(buildOIDs(unnameableCagelessOpticFixture()), testOpticLogger())

	var lcBay string
	for _, m := range inv.Modules {
		if m.Type == ModuleTypeLinecard {
			lcBay = m.BayName
		}
	}
	require.Equal(t, "Slot 2", lcBay, "the linecard keeps its slot bay")

	subs := inv.SubModules["201"]
	require.Len(t, subs, 2, "both optics survive; neither is dropped")

	seen := make(map[string]string, len(subs))
	for _, m := range subs {
		assert.Equal(t, ModuleTypeTransceiver, m.Type)
		assert.NotEqual(t, lcBay, m.BayName,
			"an optic must never be emitted into its linecard's bay")
		assert.Equal(t, m.EntIndex, m.BayName,
			"with no interface to name it, the optic's own index identifies the bay")
		if prev, dup := seen[m.BayName]; dup {
			t.Fatalf("bay %q shared by ent %s and ent %s", m.BayName, prev, m.EntIndex)
		}
		seen[m.BayName] = m.EntIndex
	}
	assert.Len(t, seen, 2, "two optics, two distinct bays")
}

// TestIsNestedOptic pins the evidence that makes a nested part with no optic
// prefix a transceiver: its own vendor type in an optic group, or its own cage
// typed or named as a transceiver cage. Boundaries matter: a group number is a
// whole sub-identifier, and the arcs are Cisco's alone.
func TestIsNestedOptic(t *testing.T) {
	const cev = "1.3.6.1.4.1.9.12.3.1."
	cases := []struct {
		name    string
		r       row
		bay     row
		ownCage bool
		want    bool
	}{
		{"own optic group", row{VendorType: cev + "9.76.5"}, row{}, false, true},
		{"own optic group with leading dot", row{VendorType: "." + cev + "9.76.5"}, row{}, false, true},
		{"own optic group with nothing after it", row{VendorType: cev + "9.76"}, row{}, false, true},
		{"own optic group, last in the set", row{VendorType: cev + "9.154.1"}, row{}, false, true},
		{"own 40G direct-attach cable group", row{VendorType: cev + "9.102.1"}, row{}, false, true},
		{"own CXP group", row{VendorType: cev + "9.106.1"}, row{}, false, true},
		{"own CXP 270G group", row{VendorType: cev + "9.134.1"}, row{}, false, true},
		{"own non-optic group", row{VendorType: cev + "9.2.608"}, row{}, false, false},
		{"own group is a longer number", row{VendorType: cev + "9.760.1"}, row{}, false, false},
		{"same suffix under another enterprise", row{VendorType: "1.3.6.1.4.1.99.12.3.1.9.76.1"}, row{}, false, false},
		{"blank vendor type", row{}, row{}, false, false},
		{"placeholder vendor type", row{VendorType: "0.0"}, row{}, false, false},
		{"own vendor type is a cage type", row{VendorType: cev + "5.115"}, row{}, false, false},
		{"cage type", row{}, row{VendorType: cev + "5.115"}, true, true},
		{"cage type with leading dot", row{}, row{VendorType: "." + cev + "5.423"}, true, true},
		{"QSFP28 SR cage", row{}, row{VendorType: cev + "5.356"}, true, true},
		{"QSFP28 CWDM cage", row{}, row{VendorType: cev + "5.367"}, true, true},
		{"third-party QSFP28 SR cage", row{}, row{VendorType: cev + "5.368"}, true, true},
		{"third-party QSFP28 CWDM cage", row{}, row{VendorType: cev + "5.372"}, true, true},
		{"GBIC cage", row{}, row{VendorType: cev + "5.142"}, true, true},
		{"CXP cage", row{}, row{VendorType: cev + "5.288"}, true, true},
		{"CPAK cage", row{}, row{VendorType: cev + "5.289"}, true, true},
		{"SFP cage of another platform", row{}, row{VendorType: cev + "5.330"}, true, true},
		{"fan tray slot", row{}, row{VendorType: cev + "5.355"}, true, false},
		{"logical fabric", row{}, row{VendorType: cev + "5.359"}, true, false},
		{"undefined container type", row{}, row{VendorType: cev + "5.360"}, true, false},
		{"power supply bay", row{}, row{VendorType: cev + "5.361"}, true, false},
		{"fan bay", row{}, row{VendorType: cev + "5.362"}, true, false},
		{"power shelf slot", row{}, row{VendorType: cev + "5.366"}, true, false},
		{"route processor slot", row{}, row{VendorType: cev + "5.373"}, true, false},
		{"cage type is a longer number", row{}, row{VendorType: cev + "5.1150"}, true, false},
		{"cage type not an optic cage", row{}, row{VendorType: cev + "5.116"}, true, false},
		{"cage type, bay not its own cage", row{}, row{VendorType: cev + "5.115"}, false, false},
		{"cage name, bay not its own cage", row{}, row{Name: "subslot 0/0 transceiver container 8"}, false, false},
		{"cage name", row{}, row{Name: "subslot 0/0 transceiver container 8"}, true, true},
		{"cage name in other case", row{}, row{Name: "Transceiver Container 1"}, true, true},
		{"cage name as a longer word", row{}, row{Name: "transceiver containers"}, true, false},
		{"optic name is not a cage name", row{}, row{Name: "subslot 0/0 transceiver 8"}, true, false},
		{"other cage wording", row{}, row{Name: "Xcvr container 1"}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isNestedOptic(tc.r, tc.bay, tc.ownCage))
		})
	}
}

// inventoryEntry returns the module or sub-module entry for an EntIndex.
func inventoryEntry(t *testing.T, inv ModuleInventory, idx string) ModuleEntry {
	t.Helper()
	for _, m := range inv.Modules {
		if m.EntIndex == idx {
			return m
		}
	}
	for _, subs := range inv.SubModules {
		for _, m := range subs {
			if m.EntIndex == idx {
				return m
			}
		}
	}
	require.Failf(t, "no inventory entry", "EntIndex %s", idx)
	return ModuleEntry{}
}

// translatedModules runs the translator and splits its output into bays and
// modules.
func translatedModules(oids ObjectIDValueMap, mode func() *config.Options, aliasMap map[string]string) ([]*diode.ModuleBay, []*diode.Module, map[string]*diode.Module) {
	dev := &diode.Device{Name: strPtr("test-router")}
	entities, ifaceMap := TranslateModulesWithAlias(oids, nil, map[int]*diode.Device{0: dev}, mode(), nil, testOpticLogger(), aliasMap, nil)
	var bays []*diode.ModuleBay
	var mods []*diode.Module
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.ModuleBay:
			bays = append(bays, v)
		case *diode.Module:
			mods = append(mods, v)
		}
	}
	return bays, mods, ifaceMap
}

// moduleBySerial returns the emitted module carrying serial, or nil.
func moduleBySerial(mods []*diode.Module, serial string) *diode.Module {
	for _, m := range mods {
		if m.Serial != nil && *m.Serial == serial {
			return m
		}
	}
	return nil
}

// moduleModels lists the type model of every emitted module.
func moduleModels(mods []*diode.Module) []string {
	var out []string
	for _, m := range mods {
		if m.ModuleType != nil && m.ModuleType.Model != nil {
			out = append(out, *m.ModuleType.Model)
		}
	}
	return out
}

// bayNamesOf lists the name of every emitted bay.
func bayNamesOf(bays []*diode.ModuleBay) []string {
	var out []string
	for _, b := range bays {
		if b.Name != nil {
			out = append(out, *b.Name)
		}
	}
	return out
}

// TestNestedOptic_CageTypeSendsOpticAndLinksInterface: an optic whose part
// number has no optic prefix, in a cage typed as an optic cage, is sent in a
// bay named for the cage, and its port links to it rather than to the module
// holding the cage.
func TestNestedOptic_CageTypeSendsOpticAndLinksInterface(t *testing.T) {
	bays, mods, ifaceMap := translatedModules(buildOIDs(cagedUnlistedOpticFixture()), modeFull, map[string]string{"473": "10008"})

	optic := moduleBySerial(mods, "SYNOPT0472")
	require.NotNil(t, optic, "the optic must be sent")
	require.NotNil(t, optic.ModuleType)
	require.NotNil(t, optic.ModuleType.Model)
	assert.Equal(t, "SYN-LX-1G", *optic.ModuleType.Model)

	names := bayNamesOf(bays)
	assert.Contains(t, names, "subslot 0/0 cage 8")
	count := 0
	for _, n := range names {
		if n == "subslot 0/0 cage 8" {
			count++
		}
	}
	assert.Equal(t, 1, count, "the cage is sent once, holding the optic, not also as an empty bay")

	require.Contains(t, ifaceMap, "10008")
	require.NotNil(t, ifaceMap["10008"].Serial)
	assert.Equal(t, "SYNOPT0472", *ifaceMap["10008"].Serial)
}

// TestNestedOptic_CageNameAloneSendsOptic: a cage named a transceiver
// container is enough, even when neither the cage nor the optic reports a
// vendor type and the optic reports no model.
func TestNestedOptic_CageNameAloneSendsOptic(t *testing.T) {
	oids := buildOIDs(namedCageUnlistedOpticFixture())
	inv := extractModuleInventory(oids, testOpticLogger())
	assert.Equal(t, ModuleTypeTransceiver, inventoryEntry(t, inv, "472").Type)

	bays, mods, _ := translatedModules(oids, modeFull, nil)
	assert.Contains(t, bayNamesOf(bays), "subslot 0/0 transceiver container 8")
	assert.Contains(t, moduleModels(mods), "Unknown", "an optic with no model or vendor type is typed Unknown")
}

// TestNestedOptic_OwnVendorTypeSendsOptic: an optic directly under a
// linecard, with no cage, is recognised by its own vendor type and named for
// the interface it serves.
func TestNestedOptic_OwnVendorTypeSendsOptic(t *testing.T) {
	bays, mods, _ := translatedModules(buildOIDs(ownVendorTypeOpticFixture()), modeFull, nil)
	require.NotNil(t, moduleBySerial(mods, "SYNOPT0025"), "the optic must be sent")
	assert.Contains(t, bayNamesOf(bays), "Ethernet1/25")
}

// TestNestedOptic_NonOpticStaysDropped: a nested part with no optic evidence
// keeps its linecard type and is not sent.
func TestNestedOptic_NonOpticStaysDropped(t *testing.T) {
	oids := buildOIDs(nestedNonOpticFixture())
	inv := extractModuleInventory(oids, testOpticLogger())
	assert.Equal(t, ModuleTypeLinecard, inventoryEntry(t, inv, "31").Type)

	_, mods, _ := translatedModules(oids, modeFull, nil)
	assert.NotContains(t, moduleModels(mods), "SYN-PORT-MOD")
}

// TestNestedOptic_LinecardsModeUnchanged: linecards mode sends the module
// holding the cage and nothing nested in it.
func TestNestedOptic_LinecardsModeUnchanged(t *testing.T) {
	_, mods, _ := translatedModules(buildOIDs(cagedUnlistedOpticFixture()), modeLinecards, nil)
	assert.Equal(t, []string{".1.3.6.1.4.1.9.12.3.1.9.2.608"}, moduleModels(mods))
	assert.Nil(t, moduleBySerial(mods, "SYNOPT0472"))
}

// TestNestedOptic_TopLevelRowInOpticCageUnchanged: the evidence is for nested
// rows only. A top-level row in an optic cage keeps the type its part number
// gives it, even with an optic group vendor type, and linecards mode still
// sends it.
func TestNestedOptic_TopLevelRowInOpticCageUnchanged(t *testing.T) {
	oids := buildOIDs([]fixtureRow{
		{"1", "0", "3", "1", "Chassis", "SYNCH0005", "SYN-CHASSIS", "Synthetic chassis", ""},
		{"40", "1", "5", "1", "", "", "", "SFP cage", "1.3.6.1.4.1.9.12.3.1.5.115"},
		{"41", "40", "9", "1", "", "", "NA", "", ".1.3.6.1.4.1.9.12.3.1.9.76.1"},
	})
	inv := extractModuleInventory(oids, testOpticLogger())
	assert.Equal(t, ModuleTypeLinecard, inventoryEntry(t, inv, "41").Type)

	_, mods, _ := translatedModules(oids, modeLinecards, nil)
	assert.Contains(t, moduleModels(mods), "NA")
}

// TestNestedOptic_LaneRowsUnderRecognisedOpticStayDropped: a per-lane row
// beneath a recognised optic has the optic's cage above it, not a cage of its
// own, so it stays dropped.
func TestNestedOptic_LaneRowsUnderRecognisedOpticStayDropped(t *testing.T) {
	rows := append(cagedUnlistedOpticFixture(),
		fixtureRow{"474", "472", "9", "1", "", "", "", "Lane 0", "0.0"})
	oids := buildOIDs(rows)
	inv := extractModuleInventory(oids, testOpticLogger())
	assert.NotEqual(t, ModuleTypeTransceiver, inventoryEntry(t, inv, "474").Type)

	bays, mods, _ := translatedModules(oids, modeFull, nil)
	assert.NotContains(t, moduleModels(mods), "0.0")
	assert.NotContains(t, bayNamesOf(bays), "474")
}

// TestNestedOptic_PartIsNeverItsOwnCage: with no container above it, a part's
// bay is synthesized from the part itself, and that never counts as a cage.
func TestNestedOptic_PartIsNeverItsOwnCage(t *testing.T) {
	oids := buildOIDs([]fixtureRow{
		{"1", "0", "3", "1", "Chassis", "SYNCH0006", "SYN-CHASSIS", "Synthetic chassis", ""},
		{"50", "1", "9", "1", "Fixed module", "SYNFM0050", "SYN-FIXED", "Fixed module", ""},
		{"51", "50", "9", "1", "x transceiver container 1", "SYNPT0051", "SYN-PART", "Part", "1.3.6.1.4.1.9.12.3.1.5.115"},
	})
	inv := extractModuleInventory(oids, testOpticLogger())
	assert.NotEqual(t, ModuleTypeTransceiver, inventoryEntry(t, inv, "51").Type)
}

// TestNestedOptic_BuiltInStillWins: a row shaped like a switch's own built-in
// ports stays built-in even inside an optic cage.
func TestNestedOptic_BuiltInStillWins(t *testing.T) {
	rows := cagedUnlistedOpticFixture()
	for i := range rows {
		if rows[i].EntIndex == "472" {
			rows[i].Model, rows[i].Serial, rows[i].Descr = "", "", "Fixed Module 0"
		}
	}
	oids := buildOIDs(rows)
	oids[oidSysObjectIDScalar] = Value{Value: ".1.3.6.1.4.1.9.1.9999"}
	inv := extractModuleInventory(oids, testOpticLogger())
	assert.Equal(t, ModuleTypeBuiltIn, inventoryEntry(t, inv, "472").Type)
}

// TestNestedOptic_PowerSupplyKeepsItsType: only linecard and unknown rows are
// upgraded. A nested power supply in a cage typed as an optic cage stays a
// power supply.
func TestNestedOptic_PowerSupplyKeepsItsType(t *testing.T) {
	rows := cagedUnlistedOpticFixture()
	for i := range rows {
		if rows[i].EntIndex == "472" {
			rows[i].Model = "PWR-SYN-1"
		}
	}
	inv := extractModuleInventory(buildOIDs(rows), testOpticLogger())
	assert.Equal(t, ModuleTypePSU, inventoryEntry(t, inv, "472").Type)
}

// TestNestedOptic_PowerSupplyBayIsNotACage: a container typed as a power
// supply bay is not an optic cage, so a part in it whose model names no
// power supply stays a linecard and is not sent as a transceiver.
func TestNestedOptic_PowerSupplyBayIsNotACage(t *testing.T) {
	oids := buildOIDs([]fixtureRow{
		{"1", "0", "3", "1", "Chassis", "SYNCH0007", "SYN-CHASSIS", "Synthetic chassis", ""},
		{"60", "1", "9", "1", "Module 1", "SYNMD0060", "SYN-MOD", "Module", ""},
		{"61", "60", "5", "1", "Bay 1", "", "", "Bay", "1.3.6.1.4.1.9.12.3.1.5.361"},
		{"62", "61", "9", "1", "Supply 1", "SYNPS0062", "SYN-PS-AC", "Supply", ""},
	})
	inv := extractModuleInventory(oids, testOpticLogger())
	assert.Equal(t, ModuleTypeLinecard, inventoryEntry(t, inv, "62").Type)

	_, mods, _ := translatedModules(oids, modeFull, nil)
	assert.Nil(t, moduleBySerial(mods, "SYNPS0062"))
}
