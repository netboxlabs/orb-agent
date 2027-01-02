package mapping

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
	"google.golang.org/protobuf/proto"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// TestChassisInventoryMapper_IsNoOp confirms the mapper accepts
// chassis_inventory PDUs without producing entities. Inventory data
// is consumed by TranslateAsStack later, not by this Map call.
func TestChassisInventoryMapper_IsNoOp(t *testing.T) {
	logger := slog.Default()
	registry := NewEntityRegistry(logger)
	mapper := &ChassisInventoryMapper{logger: logger}

	entry := &Entry{
		Entity: string(ChassisInventoryEntityType),
		Field:  "_id",
	}
	// Synthesize one entPhysicalSerialNum row.
	values := map[ObjectIDIndex]*ObjectIDValue{
		"11.1": {
			OID:    ".1.3.6.1.2.1.47.1.1.1.1.11.1",
			Index:  "11.1",
			Parent: ".1.3.6.1.2.1.47.1.1.1.1.11",
			Value:  "FCW123",
		},
	}

	result := mapper.Map(values, entry, registry, &config.Defaults{})
	assert.Nil(t, result, "ChassisInventoryMapper must not emit entities directly")
}

func TestExtractInventory_TwoMemberStack(t *testing.T) {
	logger := slog.Default()
	inv := extractInventory(fixtureCisco3850TwoMemberStack(), logger)

	assert.Len(t, inv.Members, 2)
	assert.Equal(t, 1, inv.Members[0].ID)
	assert.Equal(t, "FCW2147L0K3", inv.Members[0].Serial)
	assert.Equal(t, "WS-C3850-48P", inv.Members[0].Model)
	assert.Equal(t, "Switch 1", inv.Members[0].EntName)
	assert.Equal(t, "1", inv.Members[0].EntPhysicalIndex)

	assert.Equal(t, 2, inv.Members[1].ID)
	assert.Equal(t, "FCW2147L0K4", inv.Members[1].Serial)
	assert.Equal(t, "1000", inv.Members[1].EntPhysicalIndex)
}

// TestExtractInventory_WrappedStackContainer covers the Cisco
// StackWise Virtual (and similar) topology where the physical
// chassis(3) rows are NOT at the ENTITY-MIB root but nested inside a
// class=11 (stack) container. extractInventory must traverse
// entPhysicalContainedIn so wrapped chassis still qualify as members.
func TestExtractInventory_WrappedStackContainer(t *testing.T) {
	logger := slog.Default()
	inv := extractInventory(fixtureCiscoCat9400xStackWiseVirtual(), logger)

	assert.Len(t, inv.Members, 2)
	assert.True(t, inv.IsStack())

	// Switch 1 — entPhysicalIndex 2, parentRelPos=1 → derived ID 1.
	assert.Equal(t, 1, inv.Members[0].ID)
	assert.Equal(t, "FXS2238Q0WZ", inv.Members[0].Serial)
	assert.Equal(t, "C9407R", inv.Members[0].Model)
	assert.Equal(t, "Switch 1 Chassis", inv.Members[0].EntName)
	assert.Equal(t, "2", inv.Members[0].EntPhysicalIndex)

	// Switch 2 — entPhysicalIndex 500, parentRelPos=2 → derived ID 2.
	assert.Equal(t, 2, inv.Members[1].ID)
	assert.Equal(t, "FXS2238Q0WG", inv.Members[1].Serial)
	assert.Equal(t, "500", inv.Members[1].EntPhysicalIndex)
}

// TestExtractInventory_ChassisInsideNonStackParentRejected guards the
// wrapped-stack relaxation: a chassis(3) whose parent is anything
// other than class=11 (stack) — e.g. an arbitrary chassis nested in
// another chassis, or a chassis in a container(5) for some vendor
// quirk — must NOT be treated as a stack member. This keeps the
// flat-vs-wrapped distinction explicit.
func TestExtractInventory_ChassisInsideNonStackParentRejected(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		// Parent is class=5 (container), not class=11 (stack).
		".1.3.6.1.2.1.47.1.1.1.1.4.1": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1": {Value: "5"},
		// Chassis nested inside the container — must be rejected.
		".1.3.6.1.2.1.47.1.1.1.1.4.2":  {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.5.2":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.2": {Value: "NESTED-CHASSIS"},
	}
	inv := extractInventory(oids, logger)
	assert.Empty(t, inv.Members)
}

// TestExtractInventory_PartialRowDoesNotPanic guards the property
// that a chassis(3) row whose companion columns (containedIn, serial,
// parentRelPos, modelName, entPhysicalName) are missing from `oids`
// is safely skipped rather than panicking. ObjectIDValueMap is
// `map[string]Value` (struct value, not pointer), so a missing key
// returns the zero `Value{}` and `.Value` is the empty string —
// trimSNMPString returns "" and the row falls through the
// containedIn / empty-serial guards without entering the dereference
// path. This is the partial / ACL-filtered SNMP walk scenario flagged
// by the reviewer.
func TestExtractInventory_PartialRowDoesNotPanic(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		// Only entPhysicalClass=3 present for index 7 — all other
		// columns (containedIn, parentRel, name, serial, model) are
		// absent. extractInventory must not panic and must drop this
		// row (no containedIn → not "0", not a stack container).
		".1.3.6.1.2.1.47.1.1.1.1.5.7": {Value: "3"},
		// A second row with class=3 + containedIn but no serial —
		// must hit the "empty serial" drop path, not panic.
		".1.3.6.1.2.1.47.1.1.1.1.5.8": {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.4.8": {Value: "0"},
		// A third row class=3 + containedIn pointing at a class=11
		// parent that is NOT in oids — isStackContainerParent must
		// return false safely and the row must be dropped.
		".1.3.6.1.2.1.47.1.1.1.1.5.9":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.4.9":  {Value: "42"}, // parent index 42 not present
		".1.3.6.1.2.1.47.1.1.1.1.11.9": {Value: "VALID-SERIAL"},
	}
	// Should not panic and should produce an empty inventory.
	assert.NotPanics(t, func() {
		inv := extractInventory(oids, logger)
		assert.Empty(t, inv.Members, "all three partial/orphan rows must be dropped")
	})
}

func TestExtractInventory_StandaloneSingleChassis(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC1234ABCD"},
		".1.3.6.1.2.1.47.1.1.1.1.13.1": {Value: "ISR4321"},
	}
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 1)
	assert.Equal(t, 1, inv.Members[0].ID)
	assert.Equal(t, "FOC1234ABCD", inv.Members[0].Serial)
}

func TestExtractInventory_NonChassisRowsIgnored(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		// Module (class=9) — must NOT show up as a member.
		".1.3.6.1.2.1.47.1.1.1.1.4.5":  {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.5.5":  {Value: "9"},
		".1.3.6.1.2.1.47.1.1.1.1.11.5": {Value: "MOD-SERIAL"},
		// True chassis (class=3, containedIn=0).
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "REAL-CHASSIS"},
	}
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 1)
	assert.Equal(t, "REAL-CHASSIS", inv.Members[0].Serial)
}

func TestExtractInventory_EmptySerialDropped(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":     {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":     {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1":    {Value: ""},
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "VALID"},
	}
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 1)
	assert.Equal(t, "VALID", inv.Members[0].Serial)
}

// TestExtractInventory_NULPaddedStringsTrimmed guards the regression
// flagged by Codex/Copilot PR review: ENTITY-MIB DisplayStrings are
// often NUL-padded by vendor agents, but strings.TrimSpace doesn't
// strip \x00, so a NUL-padded "FOC1234\x00" would compare unequal to
// "FOC1234" returned by another agent — breaking dedup and stable
// matching against NetBox across runs.
func TestExtractInventory_NULPaddedStringsTrimmed(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		// Two chassis rows; serial #2 is NUL-padded but identical to #1
		// after trim — dedup must collapse them via duplicate-serial.
		".1.3.6.1.2.1.47.1.1.1.1.4.1":     {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":     {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":     {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.7.1":     {Value: "Switch 1\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1":    {Value: "FOC1234"},
		".1.3.6.1.2.1.47.1.1.1.1.13.1":    {Value: "WS-C3850-48P\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "FOC1234\x00"},
	}
	inv := extractInventory(oids, logger)
	// One survivor (dup-serial collapses two members).
	assert.Len(t, inv.Members, 1)
	m := inv.Members[0]
	assert.Equal(t, "FOC1234", m.Serial, "serial must be NUL-stripped, not \"FOC1234\\x00\"")
	assert.Equal(t, "Switch 1", m.EntName, "entName must be NUL-stripped")
	assert.Equal(t, "WS-C3850-48P", m.Model, "model must be NUL-stripped")
}

// TestExtractInventory_NULOnlySerialDropped guards the edge case where
// a vendor returns a serial consisting only of NUL bytes — must be
// dropped just like an empty-string serial.
func TestExtractInventory_NULOnlySerialDropped(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":     {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":     {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1":    {Value: "\x00\x00\x00"}, // NUL-only
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "VALID"},
	}
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 1)
	assert.Equal(t, "VALID", inv.Members[0].Serial)
}

// TestTrimSNMPString pins the contract: surrounding whitespace AND every
// NUL byte (including interior ones) are removed. NetBox/PostgreSQL rejects
// NUL anywhere in a text field, so a trailing-only trim is not enough.
func TestTrimSNMPString(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"clean passthrough", "GigabitEthernet0/1", "GigabitEthernet0/1"},
		{"trailing nul pad", "Video\x00", "Video"},
		{"trailing nul run", "FOC1234\x00\x00\x00", "FOC1234"},
		{"leading and trailing space", "  Eng  ", "Eng"},
		{"interior nul", "Video\x00Backup", "VideoBackup"},
		{"interior nul plus pad", "A\x00B\x00", "AB"},
		{"nul only", "\x00\x00", ""},
		{"empty", "", ""},
		{"surrounding ws and interior nul", " a\x00b \t", "ab"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, trimSNMPString(tc.in))
		})
	}
}

// junosThreeFPCRows is a three-member Junos Virtual Chassis: FPC 0, 1 and 2,
// numbered from 0.
func junosThreeFPCRows() ObjectIDValueMap {
	return ObjectIDValueMap{
		// 3 FPC members with parentRelPos=0 (Junos doesn't populate it).
		// IDs must come from "FPC 0", "FPC 1", "FPC 2" trailing-int parse.
		".1.3.6.1.2.1.47.1.1.1.1.4.10":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.10":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.7.10":  {Value: "FPC 0"},
		".1.3.6.1.2.1.47.1.1.1.1.11.10": {Value: "BR0001"},
		".1.3.6.1.2.1.47.1.1.1.1.4.20":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.20":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.7.20":  {Value: "FPC 1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.20": {Value: "BR0002"},
		".1.3.6.1.2.1.47.1.1.1.1.4.30":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.30":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.7.30":  {Value: "FPC 2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.30": {Value: "BR0003"},
	}
}

func TestExtractInventory_JunosFPC_TrailingIntFromName(t *testing.T) {
	logger := slog.Default()
	oids := junosThreeFPCRows()
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 3)
	assert.Equal(t, 0, inv.Members[0].ID, "FPC 0 -> id 0")
	assert.Equal(t, 1, inv.Members[1].ID, "FPC 1 -> id 1")
	assert.Equal(t, 2, inv.Members[2].ID, "FPC 2 -> id 2")
}

func TestExtractInventory_DuplicateID_DifferentSerials_RefusesEmission(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":     {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":     {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":     {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1":    {Value: "SERIAL-A"},
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "1"}, // same id, different serial
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "SERIAL-B"},
	}
	inv := extractInventory(oids, logger)
	// Ambiguous: BOTH members dropped, IDs tracked for routing warns.
	assert.Empty(t, inv.Members)
	assert.Contains(t, inv.DroppedIDs, 1)
}

func TestExtractInventory_DuplicateSerial_HigherIDDropped(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":     {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":     {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":     {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1":    {Value: "DUP-SERIAL"},
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "DUP-SERIAL"},
	}
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 1)
	assert.Equal(t, 1, inv.Members[0].ID)
	assert.Contains(t, inv.DroppedIDs, 2)
}

func TestExtractInventory_DuplicateSerial_SameID_SurvivorNotDropped(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		// Two rows reporting the same serial AND the same parentRelPos.
		".1.3.6.1.2.1.47.1.1.1.1.4.1":     {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":     {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":     {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1":    {Value: "SAME-SERIAL"},
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "SAME-SERIAL"},
	}
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 1)
	assert.Equal(t, 1, inv.Members[0].ID)
	// The surviving member's id must NOT be in DroppedIDs — otherwise
	// routing would silently skip its interfaces.
	_, isDropped := inv.DroppedIDs[1]
	assert.False(t, isDropped, "surviving member id must not be in DroppedIDs")
}

func TestExtractInventory_IsStack(t *testing.T) {
	logger := slog.Default()
	assert.False(t, ChassisInventory{}.IsStack(), "empty -> standalone")
	assert.False(t, extractInventory(ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "S"},
	}, logger).IsStack(), "1 member -> standalone")
	assert.True(t, extractInventory(fixtureCisco3850TwoMemberStack(), logger).IsStack())
}

func TestBuildMasterRef_CarriesAllMatcherFields(t *testing.T) {
	master := &diode.Device{
		Name:     strPtr("3850-stack"),
		Serial:   strPtr("FCW2147L0K3"),
		AssetTag: strPtr("ASSET-1"),
		Site:     &diode.Site{Name: strPtr("dc1")},
		Tenant:   &diode.Tenant{Name: strPtr("acme")},
		Role:     &diode.DeviceRole{Name: strPtr("access")},
		DeviceType: &diode.DeviceType{
			Model:        strPtr("WS-C3850-48P"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Cisco")},
		},
		PrimaryIp4: &diode.IPAddress{
			Address: strPtr("10.0.0.1/24"),
			// AssignedObject populated on rich master — MUST be stripped on ref.
			AssignedObject: &diode.Interface{Name: strPtr("Vlan1")},
		},
		// source_match value shape matches policy.setDeviceSourceMatch:
		// the value is a nested diode.Metadata with "netbox_id".
		Metadata: diode.Metadata{"source_match": diode.Metadata{"netbox_id": 42}},
	}

	ref := buildMasterRef(master)

	assert.Equal(t, "3850-stack", *ref.Name)
	assert.Equal(t, "FCW2147L0K3", *ref.Serial)
	assert.Equal(t, "ASSET-1", *ref.AssetTag)
	assert.Equal(t, "dc1", *ref.Site.Name)
	assert.Equal(t, "acme", *ref.Tenant.Name)
	assert.Equal(t, "access", *ref.Role.Name)
	assert.Equal(t, "WS-C3850-48P", *ref.DeviceType.Model)
	// The master ref carries no primary IP. The reconciler resolves the
	// circular primary-IP reference only within a single change set, and
	// the master ref is never the entity that closes that cycle (only the
	// top-level cycle-closer IPAddress entity is). Carrying a matcher-only
	// primary IP here would make the master ref try to SET
	// device.primary_ip4 and fail on first ingest.
	assert.Nil(t, ref.PrimaryIp4, "master ref must not carry primary_ip4 — it never closes the cycle")
	assert.Nil(t, ref.PrimaryIp6)
	assert.Nil(t, ref.VirtualChassis, "non-recursion")
	assert.Nil(t, ref.VcPosition, "VcPosition would only feed unreachable matcher #8")
	assert.Equal(t, diode.Metadata{"netbox_id": 42}, ref.Metadata["source_match"])
}

func TestBuildMasterRef_NilMasterReturnsNil(t *testing.T) {
	assert.Nil(t, buildMasterRef(nil))
}

func TestBuildMasterRef_OmitsUnsetFields(t *testing.T) {
	master := &diode.Device{Name: strPtr("x"), Serial: strPtr("y")}
	ref := buildMasterRef(master)
	assert.Nil(t, ref.AssetTag)
	assert.Nil(t, ref.PrimaryIp4)
	assert.Nil(t, ref.PrimaryIp6)
	assert.Nil(t, ref.Site)
}

func TestBuildMasterRef_DropsRackPlacement(t *testing.T) {
	pos := 40.0
	master := &diode.Device{
		Name:     strPtr("stack"),
		Rack:     &diode.Rack{Name: strPtr("R12")},
		Position: &pos,
		Face:     strPtr("front"),
	}
	ref := buildMasterRef(master)
	assert.Nil(t, ref.Rack)
	assert.Nil(t, ref.Position)
	assert.Nil(t, ref.Face)
}

func TestBuildMemberDevice_CarriesVcPositionAndMatcherBlock(t *testing.T) {
	master := &diode.Device{
		Name:     strPtr("3850-stack"),
		Site:     &diode.Site{Name: strPtr("dc1")},
		Tenant:   &diode.Tenant{Name: strPtr("acme")},
		Role:     &diode.DeviceRole{Name: strPtr("access")},
		Platform: &diode.Platform{Name: strPtr("ios-xe")},
		AssetTag: strPtr("MASTER-ASSET"),
		DeviceType: &diode.DeviceType{
			Model:        strPtr("WS-C3850-48P"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Cisco")},
		},
	}
	masterRef := buildMasterRef(master)
	member := ChassisMember{ID: 2, Serial: "FCW2147L0K4", Model: "WS-C3850-12X"}

	dev := buildMemberDevice(master, member, masterRef, "3850-stack", "")

	assert.Equal(t, "3850-stack-2", *dev.Name)
	assert.Equal(t, "FCW2147L0K4", *dev.Serial)
	assert.Nil(t, dev.AssetTag, "AssetTag must be CLEARED on members")
	assert.Equal(t, int64(2), *dev.VcPosition)
	assert.NotNil(t, dev.VirtualChassis)
	assert.Equal(t, "3850-stack", *dev.VirtualChassis.Name)
	assert.NotNil(t, dev.VirtualChassis.Master)
	assert.Equal(t, "3850-stack", *dev.VirtualChassis.Master.Name)
	assert.Nil(t, dev.VirtualChassis.Master.VirtualChassis, "non-recursion")

	assert.Equal(t, "dc1", *dev.Site.Name)
	assert.Equal(t, "acme", *dev.Tenant.Name)
	assert.Equal(t, "access", *dev.Role.Name)
	assert.Equal(t, "ios-xe", *dev.Platform.Name)

	// Per-member DeviceType from entPhysicalModelName, not master's.
	assert.Equal(t, "WS-C3850-12X", *dev.DeviceType.Model)
}

// TestBuildMemberDevice_InheritsMasterLocation guards finding #16:
// when DeviceMapper.applyDefaults attaches `defaults.location` to the
// master Device (which happens BEFORE TranslateAsStack builds the
// non-master member devices), every member must also carry that
// Location. Without this propagation, members would be ingested into
// NetBox without the operator-configured location while the master /
// standalone case has it — silently splitting one logical stack
// across multiple NetBox locations.
func TestBuildMemberDevice_InheritsMasterLocation(t *testing.T) {
	site := &diode.Site{Name: strPtr("dc1")}
	loc := &diode.Location{Name: strPtr("rack-42"), Site: site}
	master := &diode.Device{
		Name:     strPtr("stack"),
		Site:     site,
		Location: loc,
	}
	masterRef := buildMasterRef(master)
	member := ChassisMember{ID: 2, Serial: "X", Model: "ModelB"}

	dev := buildMemberDevice(master, member, masterRef, "stack", "")

	require.NotNil(t, dev.Location, "members must inherit master.Location")
	assert.Same(t, loc, dev.Location,
		"Location is pointer-shared with master (mirrors Site/Tenant/Role/Platform sharing)")
	assert.Equal(t, "rack-42", *dev.Location.Name)
}

// A member is its own device, possibly in another rack, so the target's
// placement stays on the master: a member keeps whatever NetBox has.
func TestBuildMemberDevice_TakesNoPlacement(t *testing.T) {
	site := &diode.Site{Name: strPtr("DC1")}
	rack := &diode.Rack{Name: strPtr("R12"), Site: site}
	pos := 40.0
	master := &diode.Device{
		Name:     strPtr("stack"),
		Site:     site,
		Rack:     rack,
		Position: &pos,
		Face:     strPtr("front"),
	}
	masterRef := buildMasterRef(master)
	member := ChassisMember{ID: 2, Serial: "X", Model: "ModelB"}

	dev := buildMemberDevice(master, member, masterRef, "stack", "")

	assert.Nil(t, dev.Rack, "a stack may span racks, so a member keeps the rack NetBox has")
	assert.Nil(t, dev.Position, "a member's U is not the master's")
	assert.Nil(t, dev.Face)
}

// With the master in a rack a member gets no location either: NetBox
// refuses a location that differs from the location of the member's own rack.
func TestBuildMemberDevice_RackedMasterLeavesTheMemberLocation(t *testing.T) {
	site := &diode.Site{Name: strPtr("DC1")}
	loc := &diode.Location{Name: strPtr("Row 1"), Site: site}
	master := &diode.Device{
		Name:     strPtr("stack"),
		Site:     site,
		Location: loc,
		Rack:     &diode.Rack{Name: strPtr("R12"), Site: site, Location: loc},
	}
	masterRef := buildMasterRef(master)
	member := ChassisMember{ID: 2, Serial: "X", Model: "ModelB"}

	dev := buildMemberDevice(master, member, masterRef, "stack", "")

	assert.Nil(t, dev.Location, "the member keeps the location NetBox has, matching its own rack")
	assert.Same(t, site, dev.Site)
}

func TestBuildMemberDevice_FallsBackToMasterDeviceTypeWhenModelEmpty(t *testing.T) {
	master := &diode.Device{
		Name: strPtr("stack"),
		DeviceType: &diode.DeviceType{
			Model:        strPtr("ModelA"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("VendorA")},
		},
	}
	masterRef := buildMasterRef(master)
	member := ChassisMember{ID: 2, Serial: "X", Model: ""}

	dev := buildMemberDevice(master, member, masterRef, "stack", "")
	assert.Equal(t, "ModelA", *dev.DeviceType.Model,
		"member device_type falls back to master when entPhysicalModelName is empty")
}

func TestTranslateAsStack_StandaloneSetsSerialAndReturnsUnchangedShape(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("standalone")}
	iface := &diode.Interface{Name: strPtr("Gi0/0/0"), Device: master}
	entities := []diode.Entity{master, iface}
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC0001"},
	}

	out := TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	assert.Len(t, out, 2, "shape unchanged on standalone")
	assert.Equal(t, "FOC0001", *master.Serial)
}

func TestTranslateAsStack_TwoMemberStackEmitsVCAndMember(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name:   strPtr("3850-stack.example"),
		Site:   &diode.Site{Name: strPtr("dc1")},
		Tenant: &diode.Tenant{Name: strPtr("acme")},
		DeviceType: &diode.DeviceType{
			Model:        strPtr("WS-C3850-48P"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Cisco")},
		},
	}
	ifaceM1 := &diode.Interface{Name: strPtr("GigabitEthernet1/0/1"), Device: master}
	ifaceM2 := &diode.Interface{Name: strPtr("GigabitEthernet2/0/1"), Device: master}
	entities := []diode.Entity{master, ifaceM1, ifaceM2}
	// No alias-table coverage in this fixture — ifName parsing drives routing.
	ifIndexByIface := map[*diode.Interface]int{}

	out := TranslateAsStack(entities, fixtureCisco3850TwoMemberStack(), ifIndexByIface, nil, "", ModelNotPinned, logger)

	// master + VC + 1 member + 2 interfaces = 5
	var vc *diode.VirtualChassis
	var members []*diode.Device
	for _, e := range out {
		switch v := e.(type) {
		case *diode.VirtualChassis:
			vc = v
		case *diode.Device:
			if v != master {
				members = append(members, v)
			}
		}
	}
	assert.NotNil(t, vc)
	assert.Equal(t, "3850-stack.example", *vc.Name)
	assert.Len(t, members, 1)
	assert.Equal(t, "FCW2147L0K4", *members[0].Serial)
	assert.Equal(t, int64(2), *members[0].VcPosition)

	// Tenant propagation: members and the VC master ref inherit the
	// master's tenant (which defaults.tenant sets on the master device).
	require.NotNil(t, members[0].Tenant)
	assert.Equal(t, "acme", *members[0].Tenant.Name,
		"member device inherits master tenant")
	require.NotNil(t, vc.Master)
	require.NotNil(t, vc.Master.Tenant)
	assert.Equal(t, "acme", *vc.Master.Tenant.Name,
		"VC master ref carries master tenant")

	// Master remains plain (no VcPosition, no VirtualChassis).
	assert.Nil(t, master.VcPosition)
	assert.Nil(t, master.VirtualChassis)
	assert.Equal(t, "FCW2147L0K3", *master.Serial,
		"master Serial set from chassis row 1")

	// The chassis' master ref carries the master's position, its member id.
	require.NotNil(t, vc.Master.VcPosition)
	assert.Equal(t, int64(1), *vc.Master.VcPosition)

	// Interface routing: Gi1/0/1 -> master; Gi2/0/1 -> member.
	assert.Equal(t, master, ifaceM1.Device, "Gi1/0/1 stays on master")
	assert.Equal(t, "3850-stack.example-2", *ifaceM2.Device.Name,
		"Gi2/0/1 routes to member 2")
}

// TestTranslateAsStack_CiscoStackWiseVirtual_EmitsVCAndMember
// validates the end-to-end wrapped-stack path against a real Cisco
// Catalyst 9400X-SVL recording shape: two chassis(3) rows nested
// inside a class=11 (stack) container. Without the wrapped-stack
// relaxation in extractInventory, this test reproduces the bug
// observed in orb-test-lab where TranslateAsStack falls through to
// the single-Device path on real StackWise Virtual hardware.
func TestTranslateAsStack_CiscoStackWiseVirtual_EmitsVCAndMember(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("c9400x-svl.example"),
		Site: &diode.Site{Name: strPtr("dc1")},
		DeviceType: &diode.DeviceType{
			Model:        strPtr("C9407R"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Cisco")},
		},
	}
	ifaceM1 := &diode.Interface{Name: strPtr("HundredGigE1/0/1"), Device: master}
	ifaceM2 := &diode.Interface{Name: strPtr("HundredGigE2/0/1"), Device: master}
	entities := []diode.Entity{master, ifaceM1, ifaceM2}
	ifIndexByIface := map[*diode.Interface]int{}

	out := TranslateAsStack(entities, fixtureCiscoCat9400xStackWiseVirtual(), ifIndexByIface, nil, "", ModelNotPinned, logger)

	var vc *diode.VirtualChassis
	var members []*diode.Device
	for _, e := range out {
		switch v := e.(type) {
		case *diode.VirtualChassis:
			vc = v
		case *diode.Device:
			if v != master {
				members = append(members, v)
			}
		}
	}
	assert.NotNil(t, vc, "StackWise Virtual must emit a VirtualChassis")
	assert.Equal(t, "c9400x-svl.example", *vc.Name)
	assert.Len(t, members, 1)
	assert.Equal(t, "FXS2238Q0WG", *members[0].Serial,
		"member device serial comes from the second chassis row")
	assert.Equal(t, int64(2), *members[0].VcPosition)

	// Master gets the lowest-id chassis serial; remains plain (no VC ref).
	assert.Nil(t, master.VcPosition)
	assert.Nil(t, master.VirtualChassis)
	assert.Equal(t, "FXS2238Q0WZ", *master.Serial)

	// Interface routing via ifName parsing.
	assert.Equal(t, master, ifaceM1.Device, "HundredGigE1/0/1 stays on master")
	assert.Equal(t, "c9400x-svl.example-2", *ifaceM2.Device.Name,
		"HundredGigE2/0/1 routes to member 2")
}

func TestTranslateAsStack_DroppedMemberIfaceSkippedWithWarn(t *testing.T) {
	// 3-row inventory with member 2 dropped via duplicate id; an
	// interface named Gi2/0/1 must be EXCLUDED from the output
	// (not silently routed to master).
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("stack"), DeviceType: &diode.DeviceType{Model: strPtr("X")}}
	orphan := &diode.Interface{Name: strPtr("Gi2/0/1"), Device: master}
	memberIface := &diode.Interface{Name: strPtr("Gi3/0/1"), Device: master}
	entities := []diode.Entity{master, orphan, memberIface}

	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":  {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "S1"},
		// Two rows both claiming id=2 -> dropped as ambiguous.
		".1.3.6.1.2.1.47.1.1.1.1.4.20":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.20":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.20":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.20": {Value: "S2-A"},
		".1.3.6.1.2.1.47.1.1.1.1.4.30":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.30":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.30":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.30": {Value: "S2-B"},
		// Surviving member 3.
		".1.3.6.1.2.1.47.1.1.1.1.4.40":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.40":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.40":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.40": {Value: "S3"},
	}

	out := TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	// Orphan (Gi2/0/1) is excluded.
	for _, e := range out {
		if iface, ok := e.(*diode.Interface); ok {
			assert.NotEqual(t, "Gi2/0/1", *iface.Name,
				"orphaned member-2 port must be skipped, not routed to master")
		}
	}
	// Member-3 port survives.
	found := false
	for _, e := range out {
		if iface, ok := e.(*diode.Interface); ok && *iface.Name == "Gi3/0/1" {
			found = true
		}
	}
	assert.True(t, found, "member-3 port must remain in the output")
}

// A chassis row without a serial number is no member of the stack, and the ports
// of its unit are not the master's. Some switches have such a row, and ports, for
// every unit a stack could have. A single device keeps those of a unit that is there.
func TestTranslateAsStack_PortsOfAUnitWithoutASerialAreSkipped(t *testing.T) {
	type row struct{ position, name, model, serial string }
	unit1, unit2 := row{"1", "Unit 1", "M-24", "S1"}, row{"2", "Unit 2", "M-24", "S2"}
	all := map[string]string{"gi1/0/1": "sw", "gi2/0/1": "sw-2", "gi3/0/1": "sw", "gi3/0/2.5": "sw", "gi4/0/1": "sw", "MEth0/0/1": "sw", "Po1": "sw"}
	onOne := maps.Clone(all)
	onOne["gi2/0/1"] = "sw"
	without := func(from map[string]string, names ...string) map[string]string {
		left := maps.Clone(from)
		for _, name := range names {
			delete(left, name)
		}
		return left
	}
	for name, tt := range map[string]struct {
		rows    []row
		want    map[string]string // the device of each interface sent
		skipped string
	}{
		"two units that are not there": {
			rows:    []row{unit1, unit2, {position: "3"}, {position: "4"}},
			want:    without(all, "gi3/0/1", "gi3/0/2.5", "gi4/0/1"),
			skipped: "3: 2, 4: 1",
		},
		"a unit that tells no serial number": {
			rows:    []row{unit1, unit2, {"3", "Unit 3", "M-24", ""}},
			want:    without(all, "gi3/0/1", "gi3/0/2.5"),
			skipped: "3: 2",
		},
		"units numbered by their names, their positions begin at 0": {
			rows:    []row{{"0", "Unit 1", "M-24", "S1"}, {"1", "Unit 2", "M-24", "S2"}, {"2", "Unit 3", "M-24", ""}},
			want:    without(all, "gi3/0/1", "gi3/0/2.5"),
			skipped: "3: 2",
		},
		"a row at the position of a member": {rows: []row{unit1, unit2, {"2", "", "", ""}}, want: all},
		"a row at the position of a member without a name": {
			rows: []row{{"1", "", "M-24", "S1"}, {"2", "", "M-24", "S2"}, {position: "2"}},
			want: all,
		},
		"a unit with another number in its name than that of its position": {
			rows:    []row{unit1, unit2, {"4", "Unit 3", "M-24", ""}},
			want:    without(all, "gi4/0/1"),
			skipped: "4: 1",
		},
		"a row without a position": {rows: []row{unit1, unit2, {"0", "", "", ""}, {"-1", "", "", ""}}, want: all},
		"a row with the name of a member": {
			rows: []row{{"0", "Unit 1", "M-24", "S1"}, {"1", "Unit 2", "M-24", "S2"}, {"2", "Unit 2", "M-24", ""}},
			want: all,
		},
		"a name with a number of another kind": {
			rows: []row{{"1", "Slot 5", "M-24", "S1"}, {"2", "Slot 6", "M-24", "S2"}, {"0", "Slot 2", "M-24", ""}},
			want: all,
		},
		"a unit at the position of a member, with a name of its own": {
			rows:    []row{unit1, unit2, {"2", "Unit 3", "M-24", ""}},
			want:    without(all, "gi3/0/1", "gi3/0/2.5"),
			skipped: "3: 2",
		},
		"a unit 0, which is not that of a name without a number": {
			rows: []row{{"0", "Unit 1", "M-24", "S1"}, {"0", "Unit 2", "M-24", "S2"}, {"0", "Unit 0", "M-24", ""}},
			want: all,
		},
		"a row whose position is the number in the name of a member": {
			rows: []row{{"0", "Unit 1", "M-24", ""}, {"1", "Unit 2", "M-24", "S2"}, {"2", "Unit 3", "M-24", "S3"}, {"3", "Unit 4", "M-24", ""}},
			want: all,
		},
		"an empty row whose position is the number in the name of one member": {
			rows: []row{{position: "1"}, {"2", "Unit 1", "M-24", "S1"}, {"3", "Chassis", "M-24", "S2"}},
			want: map[string]string{"gi1/0/1": "sw", "gi2/0/1": "sw", "gi3/0/1": "sw-3", "gi3/0/2.5": "sw-3", "gi4/0/1": "sw", "MEth0/0/1": "sw", "Po1": "sw"},
		},
		"units numbered by the order of their rows, one of which repeats a serial number": {
			rows:    []row{{"5", "", "M-24", "S1"}, {"7", "", "M-24", "S2"}, {position: "2"}, {"0", "", "M-24", "S1"}},
			want:    without(all, "gi3/0/1", "gi3/0/2.5"),
			skipped: "3: 2",
		},
		"one unit, and two that are not there": {
			rows:    []row{unit1, {position: "2"}, {position: "3"}},
			want:    without(onOne, "gi2/0/1", "gi3/0/1", "gi3/0/2.5"),
			skipped: "2: 1, 3: 2",
		},
		"one unit, two that tell no serial number, and one that is not there": {
			rows:    []row{unit1, {"2", "Unit 2", "", ""}, {position: "3"}, {"4", "", "M-24", ""}},
			want:    without(onOne, "gi3/0/1", "gi3/0/2.5"),
			skipped: "3: 2",
		},
		"one unit that has two rows, and one that is not there": {
			rows:    []row{unit1, {"2", "", "", "S1"}, {position: "3"}},
			want:    without(onOne, "gi3/0/1", "gi3/0/2.5"),
			skipped: "3: 2",
		},
		"one unit, and an empty row whose position is the number in its name": {
			rows: []row{{position: "1"}, {"2", "Unit 1", "M-24", "S1"}},
			want: onOne,
		},
		"one unit, and an empty row beside that of a unit that tells no serial number": {
			rows: []row{unit1, {position: "2"}, {"2", "Unit 2", "", ""}, {position: "2"}},
			want: onOne,
		},
		"one unit that has two rows, and an empty row beside the second": {
			rows: []row{unit1, {position: "2"}, {"2", "", "", "S1"}},
			want: onOne,
		},
		"no unit with a serial number": {rows: []row{{position: "1"}, {position: "2"}}, want: onOne},
	} {
		t.Run(name, func(t *testing.T) {
			oids := ObjectIDValueMap{}
			for i, r := range tt.rows {
				idx := strconv.Itoa(1000 * (i + 1))
				oids[oidEntPhysicalClass+idx] = Value{Value: entPhysicalClassChassis}
				oids[oidEntPhysicalContainedIn+idx] = Value{Value: "0"}
				oids[oidEntPhysicalParentRel+idx] = Value{Value: r.position}
				oids[oidEntPhysicalName+idx] = Value{Value: r.name}
				oids[oidEntPhysicalModelName+idx] = Value{Value: r.model}
				oids[oidEntPhysicalSerialNum+idx] = Value{Value: r.serial}
			}
			master := &diode.Device{Name: strPtr("sw")}
			entities := []diode.Entity{master}
			for name := range all {
				iface := &diode.Interface{Name: strPtr(name), Device: master}
				entities = append(entities, iface,
					&diode.IPAddress{Address: strPtr("192.0.2.1/32"), AssignedObject: iface},
					&diode.MACAddress{MacAddress: strPtr("00:00:5E:00:53:01"), AssignedObject: iface})
			}
			logs := &bytes.Buffer{}
			out := TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.New(slog.NewJSONHandler(logs, nil)))

			sent := map[string]string{}
			addresses, macs := 0, 0
			for _, e := range out {
				switch v := e.(type) {
				case *diode.Interface:
					sent[*v.Name] = *v.Device.Name
				case *diode.IPAddress:
					addresses++
				case *diode.MACAddress:
					macs++
				}
			}
			assert.Equal(t, tt.want, sent)
			assert.Equal(t, [2]int{len(tt.want), len(tt.want)}, [2]int{addresses, macs})
			var skipped []string
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				var record struct {
					Msg        string `json:"msg"`
					Member     int    `json:"member_id"`
					Interfaces int    `json:"interfaces"`
				}
				if json.Unmarshal([]byte(line), &record) == nil && record.Interfaces > 0 {
					skipped = append(skipped, fmt.Sprintf("%d: %d", record.Member, record.Interfaces))
				}
			}
			assert.Equal(t, tt.skipped, strings.Join(skipped, ", "), "one warning for a unit")
		})
	}
}

// A single device keeps its ports when they do not have the number of its row, but that
// of an empty one.
func TestTranslateAsStack_PortsNumberedUnlikeTheirUnitAreKept(t *testing.T) {
	oids := ObjectIDValueMap{}
	for idx, row := range map[string][2]string{"1000": {"1", ""}, "2000": {"2", "S1"}} {
		oids[oidEntPhysicalClass+idx] = Value{Value: entPhysicalClassChassis}
		oids[oidEntPhysicalContainedIn+idx] = Value{Value: "0"}
		oids[oidEntPhysicalParentRel+idx] = Value{Value: row[0]}
		oids[oidEntPhysicalSerialNum+idx] = Value{Value: row[1]}
	}
	for _, tt := range []struct{ names, want []string }{
		{[]string{"gi1/0/1", "gi1/0/2", "Vlan1"}, []string{"gi1/0/1", "gi1/0/2", "Vlan1"}},
		{[]string{"gi1/0/1", "gi2/0/1", "Vlan1"}, []string{"gi2/0/1", "Vlan1"}},
	} {
		master := &diode.Device{Name: strPtr("sw")}
		entities := []diode.Entity{master}
		for _, name := range tt.names {
			entities = append(entities, &diode.Interface{Name: strPtr(name), Device: master})
		}
		var sent []string
		for _, e := range TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.New(slog.DiscardHandler))[1:] {
			sent = append(sent, *e.(*diode.Interface).Name)
		}
		assert.Equal(t, tt.want, sent)
	}
}

// The alias table puts a port on a unit whatever its name.
func TestTranslateAsStack_AliasedPortsOfAUnitWithoutASerial(t *testing.T) {
	oids := fixtureCisco3850TwoMemberStack()
	for idx, position := range map[string]string{"2000": "3", "3000": "1"} { // a unit's row, and one that repeats a member's position
		oids[oidEntPhysicalClass+idx] = Value{Value: entPhysicalClassChassis}
		oids[oidEntPhysicalContainedIn+idx] = Value{Value: "0"}
		oids[oidEntPhysicalParentRel+idx] = Value{Value: position}
	}
	oids[".1.3.6.1.2.1.47.1.3.2.1.2.2000.0"] = Value{Value: ".1.3.6.1.2.1.2.2.1.1.5"}
	oids[".1.3.6.1.2.1.47.1.3.2.1.2.3000.0"] = Value{Value: ".1.3.6.1.2.1.2.2.1.1.6"}
	master := &diode.Device{Name: strPtr("sw")}
	on3, on1 := &diode.Interface{Name: strPtr("Port 5"), Device: master}, &diode.Interface{Name: strPtr("Port 6"), Device: master}

	out := TranslateAsStack([]diode.Entity{master, on3, on1}, oids, map[*diode.Interface]int{on3: 5, on1: 6}, nil, "", ModelNotPinned, slog.New(slog.DiscardHandler))

	assert.NotContains(t, out, diode.Entity(on3))
	assert.Contains(t, out, diode.Entity(on1))

	// An interface whose ifIndex is not known is not the one of a row that tells 0.
	oids[".1.3.6.1.2.1.47.1.3.2.1.2.2000.0"] = Value{Value: ".1.3.6.1.2.1.2.2.1.1.0"}
	out = TranslateAsStack([]diode.Entity{master, on3}, oids, nil, nil, "", ModelNotPinned, slog.New(slog.DiscardHandler))
	assert.Contains(t, out, diode.Entity(on3))
}

// unitWithoutASerial adds a third unit, without a serial number, to
// fixtureCisco3850TwoMemberStack, at an entPhysicalIndex between those of the members.
func unitWithoutASerial() ObjectIDValueMap {
	oids := fixtureCisco3850TwoMemberStack()
	oids[oidEntPhysicalClass+"500"] = Value{Value: entPhysicalClassChassis}
	oids[oidEntPhysicalContainedIn+"500"] = Value{Value: "0"}
	oids[oidEntPhysicalParentRel+"500"] = Value{Value: "3"}
	oids[oidEntPhysicalName+"500"] = Value{Value: "Switch 3"}
	return oids
}

// aliasOn lists the interface with an ifIndex in entAliasMappingTable, for an entity in
// each of chassis.
func aliasOn(oids ObjectIDValueMap, ifIndex int, chassis ...string) {
	for _, in := range chassis {
		entity := fmt.Sprintf("%s%02d", in, ifIndex)
		oids[oidEntPhysicalContainedIn+entity] = Value{Value: in}
		oids[oidEntAliasMappingIdent+entity+".0"] = Value{Value: "." + oidIfEntryIfIndexNoDot + strconv.Itoa(ifIndex)}
	}
}

// An interface that the alias table lists on several units is on the first of them
// that is a member, and left out when none is.
func TestTranslateAsStack_InterfacesAliasedToSeveralUnits(t *testing.T) {
	oids := unitWithoutASerial()
	master := &diode.Device{Name: strPtr("sw")}
	ifaces := map[*diode.Interface]int{}
	entities := []diode.Entity{master}
	for i, tt := range []struct {
		name    string
		chassis []string // 400 and 700 are none
	}{
		{"MEth0/0/0", []string{"500", "1000"}},
		{"Eth-Trunk1", []string{"500", "700", "1000"}},
		{"Eth-Trunk2", []string{"1", "500"}},
		{"Eth-Trunk3", []string{"500"}},
		{"Eth-Trunk4", []string{"500", "700"}},
		{"Eth-Trunk5", []string{"400", "1000"}},
	} {
		aliasOn(oids, i+1, tt.chassis...)
		iface := &diode.Interface{Name: strPtr(tt.name), Device: master}
		ifaces[iface] = i + 1
		entities = append(entities, iface)
	}

	sent := map[string]string{}
	for _, e := range TranslateAsStack(entities, oids, ifaces, nil, "", ModelNotPinned, slog.New(slog.DiscardHandler)) {
		if iface, ok := e.(*diode.Interface); ok {
			sent[*iface.Name] = *iface.Device.Name
		}
	}

	assert.Equal(t, map[string]string{"MEth0/0/0": "sw-2", "Eth-Trunk1": "sw-2", "Eth-Trunk2": "sw", "Eth-Trunk5": "sw"}, sent)
}

// Nothing that is sent names an interface that is left out.
func TestTranslateAsStack_NothingNamesAPortLeftOut(t *testing.T) {
	oids := unitWithoutASerial()
	master := &diode.Device{Name: strPtr("sw")}
	ifaces := map[*diode.Interface]int{}
	entities := []diode.Entity{master}
	add := func(name, typ string, chassis ...string) *diode.Interface {
		iface := &diode.Interface{Name: strPtr(name), Type: strPtr(typ), Device: master}
		if parent := ExtractParentInterfaceName(name); parent != "" {
			iface.Parent = &diode.Interface{Name: strPtr(parent), Device: master}
		}
		if name == "" {
			iface.Name = nil
		}
		ifaces[iface] = len(ifaces) + 1
		aliasOn(oids, ifaces[iface], chassis...)
		entities = append(entities, iface)
		return iface
	}
	port := add("Ethernet2/1", "1000base-t", "1000")
	add("Ethernet2/1.100", "virtual")
	add("Ethernet3/1", "1000base-t", "500")
	add("Ethernet3/1.100", "virtual")
	add("Ethernet3/1.100.7", "virtual")
	add("Ethernet3/1.200", "virtual", "1000") // the table tells otherwise
	add("gi1/0/1", "1000base-t", "500")       // another number than that of its unit
	add("gi1/0/1.100", "virtual")
	add("gi3/0/1", "1000base-t", "1000")
	add("gi3/0/1.100", "virtual")
	lag := add("Eth-Trunk1", "lag", "500")
	add("mgmt0", "1000base-t", "500")
	add("mgmt0", "1000base-t", "1")
	add("mgmt0.5", "virtual")
	add("me0", "1000base-t", "1000")
	add("me0", "1000base-t", "1")
	add("me0.0", "virtual")
	add("gi101/1/0/1", "1000base-t", "500")
	add("gi101/1/0/1", "1000base-t")
	add("gi101/1/0/1.5", "virtual")
	add("", "1000base-t", "500")
	add("Vlan10", "virtual")

	var sent []string
	for _, e := range TranslateAsStack(entities, oids, ifaces, nil, "", ModelNotPinned, slog.New(slog.DiscardHandler)) {
		if iface, ok := e.(*diode.Interface); ok {
			line := iface.GetName() + " " + *iface.Device.Name
			if iface.Parent != nil {
				line += " of " + *iface.Parent.Name
				assert.Equal(t, *iface.Device.Name, *iface.Parent.Device.Name, line)
			}
			sent = append(sent, line)
		}
	}
	slices.Sort(sent)
	assert.Equal(t, []string{
		"Ethernet2/1 sw-2", "Ethernet2/1.100 sw-2 of Ethernet2/1", "Ethernet3/1.200 sw-2", "Vlan10 sw",
		"gi101/1/0/1 sw", "gi101/1/0/1.5 sw of gi101/1/0/1", "gi3/0/1 sw-2", "gi3/0/1.100 sw-2 of gi3/0/1", "me0 sw", "me0 sw-2", "me0.0 sw of me0", "mgmt0 sw", "mgmt0.5 sw of mgmt0",
	}, sent)

	oids[oidDot3adAggPortAttachedAggID+strconv.Itoa(ifaces[port])] = Value{Value: strconv.Itoa(ifaces[lag])}
	AttachLagMembership(oids, ifaces, func(string) bool { return false }, slog.New(slog.DiscardHandler))
	assert.Nil(t, port.Lag)
}

// The stack has no primary address when it is on a port that is left out.
func TestTranslateAsStack_PrimaryAddressOnAPortLeftOut(t *testing.T) {
	for _, tt := range []struct {
		primary4, primary6 string // the ports they are on
	}{
		{"gi3/0/1", "gi1/0/1"},
		{"gi1/0/1", "gi3/0/1"},
		{"gi2/0/1", ""},
	} {
		master := &diode.Device{Name: strPtr("sw")}
		entities := []diode.Entity{master}
		on := map[string]string{}
		for address, port := range map[string]string{"192.0.2.7/24": tt.primary4, "2001:db8::7/64": tt.primary6} {
			if port != "" {
				on[address] = port
				entities = append(entities, &diode.IPAddress{Address: strPtr(address), AssignedObject: &diode.Interface{Name: strPtr(port), Device: master}})
			}
		}
		for _, e := range entities[1:] {
			if ip := e.(*diode.IPAddress); strings.Contains(*ip.Address, ":") {
				master.PrimaryIp6 = detachForPrimaryIP6(ip, master)
			} else {
				master.PrimaryIp4 = detachForPrimaryIP(ip, master)
			}
		}
		entities = append(entities, &diode.IPAddress{Address: strPtr("198.51.100.7/24"), AssignedObject: &diode.Interface{Name: strPtr("gi3/0/2"), Device: master}})

		TranslateAsStack(entities, unitWithoutASerial(), nil, nil, "", ModelNotPinned, slog.New(slog.DiscardHandler))

		delete(on, "198.51.100.7/24")
		for address, port := range on {
			if port == "gi3/0/1" {
				delete(on, address)
			}
		}
		primary := map[string]string{}
		for _, ip := range []*diode.IPAddress{master.PrimaryIp4, master.PrimaryIp6} {
			if ip != nil {
				primary[*ip.Address] = *interfaceOf(ip).Name
			}
		}
		assert.Equal(t, on, primary)
	}
}

// TestTranslateAsStack_IPRoutedToMemberViaAssignedObject guards
// finding #12: MapObjectIDsToEntity drops IP-assigned interfaces from
// top-level emission, so member-owned interfaces visible only through
// IP.AssignedObject must still be rerouted from master to member.
func TestTranslateAsStack_IPRoutedToMemberViaAssignedObject(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("3850-stack.example"),
		DeviceType: &diode.DeviceType{
			Model:        strPtr("WS-C3850-48P"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Cisco")},
		},
	}
	// Member-2 iface present only via IP.AssignedObject — NOT as a
	// top-level Interface entity. Today's pipeline strips it from
	// top-level when an IP references it.
	memberIface := &diode.Interface{Name: strPtr("GigabitEthernet2/0/24"), Device: master}
	memberIP := &diode.IPAddress{
		Address:        strPtr("10.0.2.24/24"),
		AssignedObject: memberIface,
	}
	entities := []diode.Entity{master, memberIP}

	out := TranslateAsStack(entities, fixtureCisco3850TwoMemberStack(), nil, nil, "", ModelNotPinned, logger)

	// The IP survived and its nested Interface.Device now points at member-2.
	var seenIP *diode.IPAddress
	for _, e := range out {
		if ip, ok := e.(*diode.IPAddress); ok {
			seenIP = ip
		}
	}
	assert.NotNil(t, seenIP)
	iface, _ := seenIP.AssignedObject.(*diode.Interface)
	assert.Equal(t, "3850-stack.example-2", *iface.Device.Name,
		"IP.AssignedObject.Interface.Device must be re-pointed to member-2")
}

// TestTranslateAsStack_OrphanIPFiltered guards finding #12: an IP
// assigned to an interface that was skipped (parsed to a dropped
// member id) must NOT be ingested — otherwise NetBox sees an IP
// with a dangling AssignedObject.
func TestTranslateAsStack_OrphanIPFiltered(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("stack"), DeviceType: &diode.DeviceType{Model: strPtr("X")}}
	orphanIface := &diode.Interface{Name: strPtr("Gi2/0/1"), Device: master}
	orphanIP := &diode.IPAddress{
		Address:        strPtr("10.0.0.99/24"),
		AssignedObject: orphanIface,
	}
	entities := []diode.Entity{master, orphanIface, orphanIP}

	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":  {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "S1"},
		// Member 2 duplicated -> dropped as ambiguous.
		".1.3.6.1.2.1.47.1.1.1.1.4.20":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.20":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.20":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.20": {Value: "S2-A"},
		".1.3.6.1.2.1.47.1.1.1.1.4.30":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.30":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.30":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.30": {Value: "S2-B"},
		// Real member 3.
		".1.3.6.1.2.1.47.1.1.1.1.4.40":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.40":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.40":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.40": {Value: "S3"},
	}

	out := TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	for _, e := range out {
		_, isIP := e.(*diode.IPAddress)
		assert.False(t, isIP, "IP assigned to a skipped (orphan) interface must be filtered")
	}
}

// Every chassis row reports parentRelPos=1 and is named "Chassis", so both
// primary id signals are useless and the stack collapsed to a single Device
// before the descendant tier existed. The containment tree numbers
// the members, so the VC and its member Devices are emitted.
func TestTranslateAsStack_IndistinctChassisRowsResolvedByDescendants(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("stack-indistinct.example"),
		Site: &diode.Site{Name: strPtr("dc1")},
		DeviceType: &diode.DeviceType{
			Model:        strPtr("switch-48g-4sfp"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Example Networks")},
		},
	}
	memberIface := &diode.Interface{Name: strPtr("2/1/24"), Device: master}
	entities := []diode.Entity{master, memberIface}

	out := TranslateAsStack(entities, fixtureIndistinctChassisRowsStack(), nil, nil, "", ModelNotPinned, logger)

	var members []*diode.Device
	for _, e := range out {
		if d, ok := e.(*diode.Device); ok && d != master {
			members = append(members, d)
		}
	}
	assert.Len(t, members, 1)
	assert.Equal(t, "SN0000000201", *members[0].Serial)
	assert.Equal(t, "SN0000000101", *master.Serial, "master pins to the lowest-index chassis")
	assert.Equal(t, "stack-indistinct.example-2", *memberIface.Device.Name)

	// Master and members must land on ONE device_type, both taken from their
	// own chassis row. Guarding only the master would split a stack across two.
	assert.Equal(t, "SWITCH-48G-4SFP", *master.DeviceType.Model)
	assert.Equal(t, "SWITCH-48G-4SFP", *members[0].DeviceType.Model)
	assert.Equal(t, "Example Networks", *master.DeviceType.Manufacturer.Name)
}

// The unit of a row without a serial number goes by its ports where the members do.
func TestTranslateAsStack_PortsOfAUnitNumberedByThemAreSkipped(t *testing.T) {
	master := &diode.Device{Name: strPtr("sw")}
	entities := []diode.Entity{master}
	for _, name := range []string{"1/1/1", "2/1/1", "3/1/1", "4/1/1"} {
		entities = append(entities, &diode.Interface{Name: strPtr(name), Device: master})
	}

	sent := map[string]string{}
	for _, e := range TranslateAsStack(entities, fixtureIndistinctChassisRowsStackN(3, 2), nil, nil, "", ModelNotPinned, slog.New(slog.DiscardHandler)) {
		if iface, ok := e.(*diode.Interface); ok {
			sent[*iface.Name] = *iface.Device.Name
		}
	}

	assert.Equal(t, map[string]string{"1/1/1": "sw", "2/1/1": "sw-2", "4/1/1": "sw"}, sent)
}

func TestExtractInventory_IndistinctChassisRowsNumberedByDescendants(t *testing.T) {
	inv := extractInventory(fixtureIndistinctChassisRowsStack(), slog.Default())
	assert.True(t, inv.IsStack())
	assert.Len(t, inv.Members, 2)
	assert.Equal(t, 1, inv.Members[0].ID)
	assert.Equal(t, 2, inv.Members[1].ID)
	assert.Empty(t, inv.DroppedIDs, "nothing may be refused once the tier resolves the set")
}

func TestExtractInventory_SixIndistinctChassisRowsNumberedByDescendants(t *testing.T) {
	// Scale check on the shape of a real six-member capture: the per-member
	// partition must stay clean as the tree grows.
	inv := extractInventory(fixtureIndistinctChassisRowsStackN(6, 6), slog.Default())
	assert.Len(t, inv.Members, 6)
	for i, m := range inv.Members {
		assert.Equal(t, i+1, m.ID)
	}
}

func TestExtractInventory_SixMemberStackReportingOneSerialCollapsesToStandalone(t *testing.T) {
	// As captured: the agent serials only its first chassis. Rows with no
	// serial are dropped before id derivation, so a six-member stack presents
	// as a single standalone Device. Pinned because NetBox shows no trace of
	// it — the five drops are visible only as "chassis row dropped: empty
	// serial" lines in the agent log.
	inv := extractInventory(fixtureIndistinctChassisRowsStackN(6, 1), slog.Default())
	assert.Len(t, inv.Members, 1)
	assert.False(t, inv.IsStack())
	assert.Nil(t, inv.Members[0].DescendantIDs, "single-member sets carry no descendant signal")
}

func TestTranslateAsStack_SingleMemberWrappedStackSetsSerialOnly(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("single-member.example"),
		Site: &diode.Site{Name: strPtr("dc1")},
	}
	entities := []diode.Entity{master}

	out := TranslateAsStack(entities, fixtureSingleMemberWrappedStack(), nil, nil, "", ModelNotPinned, logger)

	assert.Len(t, out, 1, "one chassis row emits no VirtualChassis")
	assert.Equal(t, "SN0000000101", *master.Serial)
}

// A stack whose rows cannot be numbered by ANY tier still loses its structure,
// but must not lose its serial: only the member NUMBERING was ambiguous. The
// value comes from the lowest entPhysicalIndex — the one ordering independent
// of the disputed ids, so repeated polls of the same data agree.
func TestTranslateAsStack_RefusedStackKeepsMasterSerialWithoutVirtualChassis(t *testing.T) {
	logger := slog.Default()
	// Duplicate positive prel, uninformative names, and no port descendants
	// for the tier to read: every row is refused.
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.1.5.0": {Value: "refused.example"},
	}
	for _, m := range []struct{ idx, serial string }{
		{"201001", "SN0000000201"},
		{"101001", "SN0000000101"},
	} {
		oids[".1.3.6.1.2.1.47.1.1.1.1.4."+m.idx] = Value{Value: "0"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.5."+m.idx] = Value{Value: "3"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.6."+m.idx] = Value{Value: "1"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.7."+m.idx] = Value{Value: "Chassis"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.11."+m.idx] = Value{Value: m.serial}
	}
	master := &diode.Device{Name: strPtr("refused.example"), Site: &diode.Site{Name: strPtr("dc1")}}
	entities := []diode.Entity{master}

	out := TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	assert.Len(t, out, 1, "refused stack emits no VirtualChassis and no member Devices")
	require.NotNil(t, master.Serial, "the serial was never the ambiguous datum")
	assert.Equal(t, "SN0000000101", *master.Serial, "lowest entPhysicalIndex wins, as on the resolved path")
}

func TestTranslateAsStack_NoChassisRowsLeavesDeviceUntouched(t *testing.T) {
	// The other reason member count reaches zero: not a stack at all. Nothing
	// may be invented here.
	master := &diode.Device{Name: strPtr("plain.example"), Site: &diode.Site{Name: strPtr("dc1")}}
	out := TranslateAsStack([]diode.Entity{master},
		ObjectIDValueMap{".1.3.6.1.2.1.1.5.0": {Value: "plain.example"}}, nil, nil, "", ModelNotPinned, slog.Default())
	assert.Len(t, out, 1)
	assert.Nil(t, master.Serial)
}

// Same fixture, but routing driven by entAliasMappingTable instead of ifName
// parsing: the alias row resolves the port's entPhysicalIndex, and the
// containedIn chain walks port -> module -> chassis to find the owner.
func TestTranslateAsStack_IndistinctChassisRowsRouteViaAliasTable(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("stack-indistinct.example"),
		Site: &diode.Site{Name: strPtr("dc1")},
	}
	// Name deliberately carries NO member prefix, so a pass would have to come
	// from the alias table rather than from ParseMemberID.
	memberIface := &diode.Interface{Name: strPtr("uplink-a"), Device: master}
	entities := []diode.Entity{master, memberIface}

	out := TranslateAsStack(entities, fixtureIndistinctChassisRowsStack(),
		map[*diode.Interface]int{memberIface: 101}, nil, "", ModelNotPinned, logger)

	assert.NotEmpty(t, out)
	assert.Equal(t, "stack-indistinct.example-2", *memberIface.Device.Name)
}

func TestTranslateAsStack_JunosQFX_4MemberVC(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("vc-edge-01"),
		Site: &diode.Site{Name: strPtr("dc1")},
		DeviceType: &diode.DeviceType{
			Model:        strPtr("EX4300-48T"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Juniper")},
		},
	}
	fpc2Iface := &diode.Interface{Name: strPtr("xe-2/0/0"), Device: master}
	entities := []diode.Entity{master, fpc2Iface}

	out := TranslateAsStack(entities, fixtureJunosQFX4MemberVC(), nil, nil, "", ModelNotPinned, logger)

	var members []*diode.Device
	for _, e := range out {
		if d, ok := e.(*diode.Device); ok && d != master {
			members = append(members, d)
		}
	}
	assert.Len(t, members, 3, "4-member VC -> master + 3 member Devices")

	// Master pinned to lowest id (FPC 0).
	assert.Equal(t, "BR0000000001", *master.Serial)

	// xe-2/0/0 routes to FPC 2 member.
	assert.Equal(t, "vc-edge-01-2", *fpc2Iface.Device.Name)
}

func TestExtractInventory_CarriesAssetTag(t *testing.T) {
	logger := slog.Default()
	oids := ObjectIDValueMap{
		// Row 1: tag present (with NUL padding to prove trimming).
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":  {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "SER-1"},
		".1.3.6.1.2.1.47.1.1.1.1.15.1": {Value: "ASSET-001 \x00\x00"},
		// Row 2: no .15 column at all -> empty tag.
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "SER-2"},
	}
	inv := extractInventory(oids, logger)
	assert.Len(t, inv.Members, 2)
	assert.Equal(t, "ASSET-001", inv.Members[0].AssetTag, "NUL/whitespace padding trimmed")
	assert.Equal(t, "", inv.Members[1].AssetTag, "absent column -> empty tag")
}

func TestAssetTagWalkGating(t *testing.T) {
	mappings := []config.MappingEntry{
		{OID: "1.3.6.1.2.1.47.1.1.1.1.15", Entity: "chassis_asset", Field: "assetID"},
		{OID: "1.3.6.1.2.1.2.2.1.2", Entity: "interface", Field: "name"},
	}
	logger := slog.Default()

	off, err := NewConfig(mappings, logger, nil, nil, nil, config.Options{})
	require.NoError(t, err)
	_, walked := off.GenericObjectIDs()["1.3.6.1.2.1.47.1.1.1.1.15"]
	assert.False(t, walked, "asset tag column must not be walked with discover_asset_tags off")

	enabled := true
	on, err := NewConfig(mappings, logger, nil, nil, nil, config.Options{DiscoverAssetTags: &enabled})
	require.NoError(t, err)
	_, walked = on.GenericObjectIDs()["1.3.6.1.2.1.47.1.1.1.1.15"]
	assert.True(t, walked, "asset tag column must be walked with discover_asset_tags on")
}

// TestAssetTagWalkGating_ChildEntry mirrors TestAssetTagWalkGating but uses the
// production child-entry shape: the chassis_asset column (.15) is a child of
// a chassis_inventory parent block (parent OID 1.3.6.1.2.1.47.1.1.1), which
// is the path exercised by objectIDsForVendor when MappingEntries are present.
//
// Assertions:
//   - with Options{} (off): .15 is ABSENT, sibling .11 (serial) IS present
//   - with DiscoverAssetTags: &true: .15 IS present
func TestAssetTagWalkGating_ChildEntry(t *testing.T) {
	const (
		parentOID   = "1.3.6.1.2.1.47.1.1.1"
		serialOID   = ".1.3.6.1.2.1.47.1.1.1.1.11"
		assetTagOID = ".1.3.6.1.2.1.47.1.1.1.1.15"
	)

	// Mirror the chassis_inventory parent + child block from policy/mapping.yaml.
	mappings := []config.MappingEntry{
		{
			OID: parentOID, Entity: "chassis_inventory", Field: "_id", IdentifierSize: 2,
			MappingEntries: []config.MappingEntry{
				{OID: serialOID, Entity: "chassis_inventory", Field: "serialNumber"},
				{OID: assetTagOID, Entity: "chassis_asset", Field: "assetID"},
			},
		},
	}
	logger := slog.Default()

	// Case 1: discover_asset_tags off (default Options{}).
	off, err := NewConfig(mappings, logger, nil, nil, nil, config.Options{})
	require.NoError(t, err)
	gen := off.GenericObjectIDs()
	_, hasAsset := gen[assetTagOID]
	assert.False(t, hasAsset,
		"asset tag child column must not be walked with discover_asset_tags off")
	_, hasSerial := gen[serialOID]
	assert.True(t, hasSerial,
		"sibling chassis_inventory serial column must remain present when asset tag is off")

	// Case 2: discover_asset_tags on.
	enabled := true
	on, err := NewConfig(mappings, logger, nil, nil, nil, config.Options{DiscoverAssetTags: &enabled})
	require.NoError(t, err)
	gen = on.GenericObjectIDs()
	_, hasAsset = gen[assetTagOID]
	assert.True(t, hasAsset,
		"asset tag child column must be walked with discover_asset_tags on")
}

// TestAssetTagWalkGating_VendorEntry tests the vendor-scoped path through
// objectIDsForVendor: a chassis_asset child entry under a vendor-scoped
// parent must be excluded from VendorObjectIDs when discover_asset_tags is
// off, and included when the option is on.
func TestAssetTagWalkGating_VendorEntry(t *testing.T) {
	const (
		vendor      = "cisco"
		parentOID   = "1.3.6.1.2.1.47.1.1.1"
		serialOID   = ".1.3.6.1.2.1.47.1.1.1.1.11"
		assetTagOID = ".1.3.6.1.2.1.47.1.1.1.1.15"
	)

	// Vendor-scoped chassis_inventory parent with a chassis_asset child.
	mappings := []config.MappingEntry{
		{
			OID: parentOID, Entity: "chassis_inventory", Field: "_id", IdentifierSize: 2,
			Vendor: vendor,
			MappingEntries: []config.MappingEntry{
				{OID: serialOID, Entity: "chassis_inventory", Field: "serialNumber"},
				{OID: assetTagOID, Entity: "chassis_asset", Field: "assetID"},
			},
		},
	}
	logger := slog.Default()

	// Case 1: discover_asset_tags off (default Options{}).
	off, err := NewConfig(mappings, logger, nil, nil, nil, config.Options{})
	require.NoError(t, err)
	vend := off.VendorObjectIDs(vendor)
	_, hasAsset := vend[assetTagOID]
	assert.False(t, hasAsset,
		"vendor asset tag child column must not be walked with discover_asset_tags off")
	_, hasSerial := vend[serialOID]
	assert.True(t, hasSerial,
		"sibling chassis_inventory serial column must remain present when asset tag is off")

	// Case 2: discover_asset_tags on.
	enabled := true
	on, err := NewConfig(mappings, logger, nil, nil, nil, config.Options{DiscoverAssetTags: &enabled})
	require.NoError(t, err)
	vend = on.VendorObjectIDs(vendor)
	_, hasAsset = vend[assetTagOID]
	assert.True(t, hasAsset,
		"vendor asset tag child column must be walked with discover_asset_tags on")
}

// stubManufacturers and stubDeviceLookup satisfy the data.ManufacturerRetriever
// and data.DeviceRetriever interfaces with harmless no-op implementations so
// that chassis tests can run through the full DeviceMapper code path without
// loading the real data files.
type stubManufacturers struct{}

func (stubManufacturers) GetManufacturer(_ string) (string, error) { return "Unknown", nil }

type stubDeviceLookup struct{}

func (stubDeviceLookup) GetDevice(_ string) (string, error) { return "", nil }
func (stubDeviceLookup) GetDeviceModel(_ string, _ map[string]string) (string, error) {
	return "", nil
}

// newTestMappingConfig reads the production mapping.yaml and builds a
// *Config using the same call path as the runner.
func newTestMappingConfig(t *testing.T, logger *slog.Logger) *Config {
	t.Helper()
	data, err := os.ReadFile("../policy/mapping.yaml")
	require.NoError(t, err, "read ../policy/mapping.yaml")
	var mc config.Mapping
	require.NoError(t, yaml.Unmarshal(data, &mc), "unmarshal mapping.yaml")
	cfg, err := NewConfig(mc.Entries, logger, stubManufacturers{}, stubDeviceLookup{}, &config.Defaults{}, config.Options{})
	require.NoError(t, err, "NewConfig from production mapping.yaml")
	return cfg
}

// TestTranslateAsStack_Idempotent_ThroughFullMapperPipeline runs the full
// MapObjectIDsToEntity → TranslateAsStack pipeline twice on identical OID
// input and asserts that both runs produce byte-equivalent proto output.
// This catches nondeterminism in either stage (Go-map iteration,
// pointer reuse, etc.).
func TestTranslateAsStack_Idempotent_ThroughFullMapperPipeline(t *testing.T) {
	logger := slog.Default()

	// Build a complete OID map: chassis inventory + ifTable rows so
	// MapObjectIDsToEntity emits Devices and Interfaces, then
	// TranslateAsStack rewrites them.
	//
	// IdentifierSize must match what the real walker sets: the runner
	// calls mappingConfig.GenericObjectIDs() which returns identifierSize=1
	// for every OID (child entries with IdentifierSize==0 default to 1).
	// Without this the scalar device OIDs and the ifTable OIDs all group
	// into the same index bucket (index=""), causing nondeterministic entity
	// count depending on which mapping entry wins the bucket.
	build := func() ObjectIDValueMap {
		oids := fixtureCisco3850TwoMemberStack()
		// Patch sysName and sysObjectID (from the base fixture) to use
		// IdentifierSize=1, as the walker does.
		for k, v := range oids {
			switch k {
			case ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.1.2.0":
				v.IdentifierSize = 1
				oids[k] = v
			}
		}
		// Minimal ifTable: ifIndex 10101 = Gi1/0/1, 10201 = Gi2/0/1.
		// IdentifierSize=1 groups each by trailing ifIndex.
		oids[".1.3.6.1.2.1.2.2.1.2.10101"] = Value{Value: "GigabitEthernet1/0/1", IdentifierSize: 1}
		oids[".1.3.6.1.2.1.2.2.1.3.10101"] = Value{Value: "6", IdentifierSize: 1}
		oids[".1.3.6.1.2.1.2.2.1.2.10201"] = Value{Value: "GigabitEthernet2/0/1", IdentifierSize: 1}
		oids[".1.3.6.1.2.1.2.2.1.3.10201"] = Value{Value: "6", IdentifierSize: 1}
		return oids
	}

	run := func() []diode.Entity {
		cfg := newTestMappingConfig(t, logger)
		mapper := NewObjectIDMapper(cfg, logger, &config.Defaults{}, "10.0.0.1")
		oids := build()
		ents := mapper.MapObjectIDsToEntity(oids)
		ifIdx := mapper.InterfacesByIfIndex()
		return TranslateAsStack(ents, oids, ifIdx, nil, "", ModelNotPinned, logger)
	}

	a := run()
	b := run()

	assert.Equal(t, len(a), len(b), "entity count must be deterministic")
	for i := range a {
		if i >= len(b) {
			break
		}
		assert.IsType(t, a[i], b[i], "entity %d type mismatch", i)
	}
	marshalOpts := proto.MarshalOptions{Deterministic: true}
	for i := range a {
		if i >= len(b) {
			break
		}
		ab, err := marshalOpts.Marshal(a[i].ConvertToProtoMessage())
		require.NoError(t, err, "marshal a[%d]", i)
		bb, err := marshalOpts.Marshal(b[i].ConvertToProtoMessage())
		require.NoError(t, err, "marshal b[%d]", i)
		assert.Equal(t, ab, bb,
			"entity %d proto bytes differ — nondeterminism somewhere in MapObjectIDsToEntity or TranslateAsStack", i)
	}
}

// TestTranslateAsStack_AliasTableDroppedMemberSkipsWithWarn exercises the
// full path: entAliasMappingTable entry → dropped chassis row →
// skip-with-warn (interface excluded from output rather than mis-routed
// to master). Driven by the scenario from Fix 2 where a duplicate-serial
// drop removes the chassis row from memberByEntIdx but the alias table
// still points at its entPhysicalIndex.
func TestTranslateAsStack_AliasTableDroppedMemberSkipsWithWarn(t *testing.T) {
	// 3-member OID inventory: members 1 and 3 survive; member 2 is
	// dropped via duplicate serial. An alias entry maps ifIndex 99 to
	// the dropped entPhysicalIndex 1000 (member 2); another maps
	// ifIndex 10 to surviving entPhysicalIndex 1 (member 1).
	// This exercises the full path: alias-table → dropped chassis →
	// skip-with-warn, rather than mis-routing to master.
	master := &diode.Device{
		Name:       strPtr("dup-serial-stack"),
		DeviceType: &diode.DeviceType{Model: strPtr("WS-C3850-48P")},
	}
	droppedIface := &diode.Interface{Name: strPtr("Gi2/0/24"), Device: master}
	survivorIface := &diode.Interface{Name: strPtr("Gi1/0/1"), Device: master}
	entities := []diode.Entity{master, droppedIface, survivorIface}

	oids := ObjectIDValueMap{
		// Member 1 (entPhysicalIndex=1) — survivor.
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1":  {Value: "1"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "SERIAL-A"},
		// Member 2 (entPhysicalIndex=1000) — dropped (dup serial of member 1).
		".1.3.6.1.2.1.47.1.1.1.1.4.1000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.1000":  {Value: "2"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1000": {Value: "SERIAL-A"}, // dup → member 2 dropped
		// Member 3 (entPhysicalIndex=2000) — survivor (distinct serial).
		".1.3.6.1.2.1.47.1.1.1.1.4.2000":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.2000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.6.2000":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.2000": {Value: "SERIAL-C"},
		// Alias: dropped entPhysicalIndex 1000 → ifIndex 99.
		".1.3.6.1.2.1.47.1.3.2.1.2.1000.0": {Value: ".1.3.6.1.2.1.2.2.1.1.99"},
		// Alias: surviving entPhysicalIndex 1 → ifIndex 10.
		".1.3.6.1.2.1.47.1.3.2.1.2.1.0": {Value: ".1.3.6.1.2.1.2.2.1.1.10"},
	}

	// Build ifIndexByIface map so alias routing is exercised.
	ifIndexByIface := map[*diode.Interface]int{
		droppedIface:  99,
		survivorIface: 10,
	}

	warnLogger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	out := TranslateAsStack(entities, oids, ifIndexByIface, nil, "", ModelNotPinned, warnLogger)

	// droppedIface (Gi2/0/24, ifIndex 99 → dropped member 2) must be absent.
	for _, e := range out {
		if iface, ok := e.(*diode.Interface); ok {
			assert.NotEqual(t, "Gi2/0/24", strDeref(iface.Name),
				"interface aliased to dropped chassis row must be skipped, not routed to master")
		}
	}

	// survivorIface (Gi1/0/1, ifIndex 10 → surviving member 1 = master) must be present.
	var found bool
	for _, e := range out {
		if iface, ok := e.(*diode.Interface); ok && strDeref(iface.Name) == "Gi1/0/1" {
			found = true
		}
	}
	assert.True(t, found, "interface aliased to surviving chassis row must remain in output")
}

func TestResolveAssetTags_HappyPathAndValidation(t *testing.T) {
	logger := slog.Default()
	long := strings.Repeat("x", 51)
	members := []ChassisMember{
		{ID: 1, AssetTag: "ASSET-001"},
		{ID: 2, AssetTag: ""},   // empty -> absent from result
		{ID: 3, AssetTag: long}, // >50 runes -> warn + skip
	}
	tags := resolveAssetTags(members, "", logger)
	assert.Equal(t, map[int]string{1: "ASSET-001"}, tags)
}

func TestResolveAssetTags_DuplicatesSuppressedEverywhere(t *testing.T) {
	logger := slog.Default()
	members := []ChassisMember{
		{ID: 1, AssetTag: "DUP"},
		{ID: 2, AssetTag: "DUP"},
		{ID: 3, AssetTag: "UNIQUE"},
	}
	tags := resolveAssetTags(members, "", logger)
	assert.Equal(t, map[int]string{3: "UNIQUE"}, tags,
		"a tag shared by two chassis rows must be dropped from both")
}

func TestResolveAssetTags_DefaultsCollisionSuppressed(t *testing.T) {
	logger := slog.Default()
	members := []ChassisMember{
		{ID: 1, AssetTag: "FROM-DEFAULTS"},
		{ID: 2, AssetTag: "OK"},
	}
	tags := resolveAssetTags(members, "FROM-DEFAULTS", logger)
	assert.Equal(t, map[int]string{2: "OK"}, tags,
		"a row tag equal to the operator-supplied defaults tag must be dropped")
}

func TestResolveAssetTags_GarbageValuesSuppressed(t *testing.T) {
	logger := slog.Default()
	members := []ChassisMember{
		{ID: 1, AssetTag: "ASSET\x07001"},                  // embedded control byte
		{ID: 2, AssetTag: string([]byte{0xff, 0xfe, 'A'})}, // invalid UTF-8
		{ID: 3, AssetTag: "ASSET-OK"},
	}
	tags := resolveAssetTags(members, "", logger)
	assert.Equal(t, map[int]string{3: "ASSET-OK"}, tags,
		"control bytes and invalid UTF-8 must be suppressed")
}

func TestResolveAssetTags_PlaceholderValuesSuppressed(t *testing.T) {
	logger := slog.Default()
	members := []ChassisMember{
		{ID: 1, AssetTag: "UNKNOWN"},
		{ID: 2, AssetTag: "n/a"},
		{ID: 3, AssetTag: "None"},
		{ID: 4, AssetTag: "0"},
		{ID: 5, AssetTag: "Not Specified"},
		{ID: 6, AssetTag: "ASSET-REAL"},
	}
	tags := resolveAssetTags(members, "", logger)
	assert.Equal(t, map[int]string{6: "ASSET-REAL"}, tags,
		"well-known placeholder values must never become asset tags")
}

func TestResolveAssetTags_PlaceholderPrefixNotSuppressed(t *testing.T) {
	logger := slog.Default()
	members := []ChassisMember{
		{ID: 1, AssetTag: "NA1234"},      // starts like a placeholder but isn't one
		{ID: 2, AssetTag: "UNKNOWN-007"}, // exact match only
	}
	tags := resolveAssetTags(members, "", logger)
	assert.Equal(t, map[int]string{1: "NA1234", 2: "UNKNOWN-007"}, tags,
		"placeholder matching must be exact, not prefix-based")
}

func TestTranslateAsStack_StandaloneSetsAssetTag(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("standalone")}
	entities := []diode.Entity{master}
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC0001"},
		".1.3.6.1.2.1.47.1.1.1.1.15.1": {Value: "ASSET-STANDALONE"},
	}

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	require.NotNil(t, master.AssetTag)
	assert.Equal(t, "ASSET-STANDALONE", *master.AssetTag)
}

func TestTranslateAsStack_StandaloneDefaultsAssetTagWins(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("standalone"), AssetTag: strPtr("OPERATOR-TAG")}
	entities := []diode.Entity{master}
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC0001"},
		".1.3.6.1.2.1.47.1.1.1.1.15.1": {Value: "WIRE-TAG"},
	}

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	assert.Equal(t, "OPERATOR-TAG", *master.AssetTag,
		"defaults.asset_tag must not be overwritten by entPhysicalAssetID")
}

func TestTranslateAsStack_StandaloneEmptyAssetTagLeavesUnset(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("standalone")}
	entities := []diode.Entity{master}
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC0001"},
		".1.3.6.1.2.1.47.1.1.1.1.15.1": {Value: "\x00\x00"},
	}

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	assert.Nil(t, master.AssetTag, "NUL-only entPhysicalAssetID must leave AssetTag unset")
}

func TestTranslateAsStack_StackPerMemberAssetTags(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("3850-stack.example"),
		DeviceType: &diode.DeviceType{
			Model:        strPtr("WS-C3850-48P"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Cisco")},
		},
	}
	entities := []diode.Entity{master}
	oids := fixtureCisco3850TwoMemberStack()
	// Per-row tags layered onto the shared fixture (indices 1 and 1000).
	oids[".1.3.6.1.2.1.47.1.1.1.1.15.1"] = Value{Value: "ASSET-M1"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.15.1000"] = Value{Value: "ASSET-M2"}

	out := TranslateAsStack(entities, oids, map[*diode.Interface]int{}, nil, "", ModelNotPinned, logger)

	var members []*diode.Device
	var vc *diode.VirtualChassis
	for _, e := range out {
		switch v := e.(type) {
		case *diode.VirtualChassis:
			vc = v
		case *diode.Device:
			if v != master {
				members = append(members, v)
			}
		}
	}
	require.NotNil(t, master.AssetTag)
	assert.Equal(t, "ASSET-M1", *master.AssetTag, "master gets its own chassis row's tag")
	require.NotNil(t, vc)
	require.NotNil(t, vc.Master)
	require.NotNil(t, vc.Master.AssetTag)
	assert.Equal(t, "ASSET-M1", *vc.Master.AssetTag,
		"masterRef must carry the same matcher fields as the rich master")
	require.Len(t, members, 1)
	require.NotNil(t, members[0].AssetTag)
	assert.Equal(t, "ASSET-M2", *members[0].AssetTag, "member gets its own per-row tag")
}

func TestTranslateAsStack_StackDuplicateAssetTagsSuppressed(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("3850-stack.example")}
	entities := []diode.Entity{master}
	oids := fixtureCisco3850TwoMemberStack()
	oids[".1.3.6.1.2.1.47.1.1.1.1.15.1"] = Value{Value: "SAME"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.15.1000"] = Value{Value: "SAME"}

	out := TranslateAsStack(entities, oids, map[*diode.Interface]int{}, nil, "", ModelNotPinned, logger)

	assert.Nil(t, master.AssetTag, "duplicate tag must be suppressed on master")
	for _, e := range out {
		if d, ok := e.(*diode.Device); ok && d != master {
			assert.Nil(t, d.AssetTag, "duplicate tag must be suppressed on members")
		}
	}
}

func TestTranslateAsStack_StackMemberTagCollidingWithDefaultsSuppressed(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{Name: strPtr("3850-stack.example"), AssetTag: strPtr("OPERATOR-TAG")}
	entities := []diode.Entity{master}
	oids := fixtureCisco3850TwoMemberStack()
	// Member 2's wire tag equals the operator-supplied defaults tag on
	// the master -> must be suppressed to avoid matcher collision.
	oids[".1.3.6.1.2.1.47.1.1.1.1.15.1000"] = Value{Value: "OPERATOR-TAG"}

	out := TranslateAsStack(entities, oids, map[*diode.Interface]int{}, nil, "", ModelNotPinned, logger)

	assert.Equal(t, "OPERATOR-TAG", *master.AssetTag, "defaults tag preserved on master")
	for _, e := range out {
		if d, ok := e.(*diode.Device); ok && d != master {
			assert.Nil(t, d.AssetTag, "member tag equal to defaults tag must be suppressed")
		}
	}
}

// TestResolveAssetTags_MasterRowAgreementIsNotCollision: when
// members[0] (the master row, sorted by ID) carries the same tag as
// masterTag, that is agreement with the operator's configured default — not
// a collision. The tag must be absent from the result (it's already on the
// master), but the function must NOT warn-log it as "collides with defaults
// asset_tag". Other members sharing masterTag still get the suppression.
func TestResolveAssetTags_MasterRowAgreementIsNotCollision(t *testing.T) {
	logger := slog.Default()
	// members[0] (lowest ID) carries the same tag as masterTag — agreement.
	// members[1] carries a different tag — should survive.
	// members[2] also carries masterTag — that's a genuine collision.
	members := []ChassisMember{
		{ID: 1, AssetTag: "OPERATOR-TAG"},
		{ID: 2, AssetTag: "MEMBER-OWN"},
		{ID: 3, AssetTag: "OPERATOR-TAG"},
	}
	tags := resolveAssetTags(members, "OPERATOR-TAG", logger)
	// members[0] and members[2] are both suppressed; only members[1] survives.
	assert.Equal(t, map[int]string{2: "MEMBER-OWN"}, tags,
		"master-row agreement and non-master collision both remove the tag; unique member tag survives")
}

// TestResolveAssetTags_AllEmptyReturnsNil guards the Fix 3/5 early-return:
// when every member has an empty AssetTag, resolveAssetTags must return nil
// (not an empty map) so the caller can short-circuit without allocating.
func TestResolveAssetTags_AllEmptyReturnsNil(t *testing.T) {
	logger := slog.Default()
	members := []ChassisMember{
		{ID: 1, AssetTag: ""},
		{ID: 2, AssetTag: ""},
	}
	tags := resolveAssetTags(members, "", logger)
	assert.Nil(t, tags, "all-empty input must return nil, not an empty map")
}

// TestTranslateAsStack_StandaloneDefaultsTagAgreement guards Fix 2 at the
// TranslateAsStack level: when defaults.asset_tag == entPhysicalAssetID for
// the single chassis row, the master keeps the defaults tag and the function
// does not overwrite it with a duplicate.
func TestTranslateAsStack_StandaloneDefaultsTagAgreement(t *testing.T) {
	logger := slog.Default()
	// Operator already set OPERATOR-TAG via defaults. Wire returns the same value.
	master := &diode.Device{Name: strPtr("standalone"), AssetTag: strPtr("OPERATOR-TAG")}
	entities := []diode.Entity{master}
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC0001"},
		".1.3.6.1.2.1.47.1.1.1.1.15.1": {Value: "OPERATOR-TAG"},
	}

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, logger)

	require.NotNil(t, master.AssetTag)
	assert.Equal(t, "OPERATOR-TAG", *master.AssetTag,
		"defaults tag must survive when wire tag agrees; master.AssetTag != nil guards the if check")
}

// TestTranslateAsStack_ClaimRejectionSuppressesTag verifies that a
// claimAssetTag callback returning false suppresses the tag application
// without affecting other fields.
//
// Case 1: standalone device — valid wire tag, claimer always returns
// false → master.AssetTag must remain nil.
//
// Case 2: two-member stack — claimer rejects only the member tag
// "ASSET-M2" → master keeps its own tag, member emitted without one.
func TestTranslateAsStack_ClaimRejectionSuppressesTag(t *testing.T) {
	t.Run("standalone_claimer_rejects", func(t *testing.T) {
		logger := slog.Default()
		master := &diode.Device{Name: strPtr("standalone")}
		entities := []diode.Entity{master}
		oids := ObjectIDValueMap{
			".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
			".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
			".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC-STANDALONE"},
			".1.3.6.1.2.1.47.1.1.1.1.15.1": {Value: "ASSET-STANDALONE"},
		}
		alwaysReject := func(_ string) bool { return false }

		TranslateAsStack(entities, oids, nil, alwaysReject, "", ModelNotPinned, logger)

		assert.Nil(t, master.AssetTag, "claimer returning false must suppress standalone tag")
	})

	t.Run("stack_member_tag_rejected", func(t *testing.T) {
		logger := slog.Default()
		master := &diode.Device{
			Name:       strPtr("stack.example"),
			DeviceType: &diode.DeviceType{Model: strPtr("WS-C3850-48P")},
		}
		entities := []diode.Entity{master}
		oids := ObjectIDValueMap{
			// Member 1 (master)
			".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
			".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
			".1.3.6.1.2.1.47.1.1.1.1.6.1":  {Value: "1"},
			".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "SERIAL-M1"},
			".1.3.6.1.2.1.47.1.1.1.1.15.1": {Value: "ASSET-M1"},
			// Member 2
			".1.3.6.1.2.1.47.1.1.1.1.4.2":  {Value: "0"},
			".1.3.6.1.2.1.47.1.1.1.1.5.2":  {Value: "3"},
			".1.3.6.1.2.1.47.1.1.1.1.6.2":  {Value: "2"},
			".1.3.6.1.2.1.47.1.1.1.1.11.2": {Value: "SERIAL-M2"},
			".1.3.6.1.2.1.47.1.1.1.1.15.2": {Value: "ASSET-M2"},
		}
		// Claimer allows ASSET-M1 but rejects ASSET-M2.
		rejectM2 := func(tag string) bool { return tag != "ASSET-M2" }

		out := TranslateAsStack(entities, oids, nil, rejectM2, "", ModelNotPinned, logger)

		// master (lowest id = 1) must carry ASSET-M1.
		require.NotNil(t, master.AssetTag, "master tag must be set when claimer allows it")
		assert.Equal(t, "ASSET-M1", *master.AssetTag)

		// Member 2 Device must be present but without AssetTag.
		var member2 *diode.Device
		for _, e := range out {
			if d, ok := e.(*diode.Device); ok && d.VcPosition != nil && *d.VcPosition == 2 {
				member2 = d
				break
			}
		}
		require.NotNil(t, member2, "member 2 Device must be emitted")
		assert.Nil(t, member2.AssetTag, "member 2 tag must be suppressed by claimer")
	})
}

// TestTranslateAsStack_DefaultsTagRegisteredWithClaimer: an
// operator-supplied defaults tag on the master must be REGISTERED with
// the claimer even though it is never applied through the discovered
// path — otherwise a different target of the same policy whose wire
// entPhysicalAssetID equals the defaults value could claim it as a
// discovered tag and merge onto this device's NetBox record.
func TestTranslateAsStack_DefaultsTagRegisteredWithClaimer(t *testing.T) {
	logger := slog.Default()

	t.Run("registered_with_chassis_rows", func(t *testing.T) {
		master := &diode.Device{Name: strPtr("standalone"), AssetTag: strPtr("OPERATOR-TAG")}
		entities := []diode.Entity{master}
		oids := ObjectIDValueMap{
			".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
			".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
			".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "FOC-STANDALONE"},
		}
		var claimed []string
		recorder := func(tag string) bool {
			claimed = append(claimed, tag)
			return true
		}

		TranslateAsStack(entities, oids, nil, recorder, "", ModelNotPinned, logger)

		assert.Contains(t, claimed, "OPERATOR-TAG", "defaults tag must be registered with the claimer")
		assert.Equal(t, "OPERATOR-TAG", *master.AssetTag, "defaults tag stays on the device")
	})

	t.Run("registered_without_chassis_rows", func(t *testing.T) {
		master := &diode.Device{Name: strPtr("no-entity-mib"), AssetTag: strPtr("OPERATOR-TAG")}
		entities := []diode.Entity{master}
		var claimed []string
		recorder := func(tag string) bool {
			claimed = append(claimed, tag)
			return true
		}

		TranslateAsStack(entities, ObjectIDValueMap{}, nil, recorder, "", ModelNotPinned, logger)

		assert.Contains(t, claimed, "OPERATOR-TAG",
			"defaults tag must be registered even when the device exposes no chassis rows")
	})

	t.Run("defaults_tag_sticks_when_claim_rejected", func(t *testing.T) {
		master := &diode.Device{Name: strPtr("standalone"), AssetTag: strPtr("OPERATOR-TAG")}
		entities := []diode.Entity{master}
		alwaysReject := func(_ string) bool { return false }

		TranslateAsStack(entities, ObjectIDValueMap{}, nil, alwaysReject, "", ModelNotPinned, logger)

		assert.Equal(t, "OPERATOR-TAG", *master.AssetTag,
			"operator-supplied defaults tag is never stripped; the claimer's warn covers the conflict")
	})
}

// Regression for issue #458: zero-based entPhysicalParentRelPos must not
// collide with name-derived ids. All four members survive with the true
// 1-based member numbers taken from entPhysicalName.
func TestExtractInventory_ZeroBasedParentRelStack(t *testing.T) {
	inv := extractInventory(fixtureZeroBasedParentRelWrappedStack(), slog.Default())

	require.Len(t, inv.Members, 4)
	assert.Empty(t, inv.DroppedIDs)
	// Non-sequential member numbers (1,2,4,5) prove the ids came from the
	// name tier, not ordinal walk order.
	wantIDs := []int{1, 2, 4, 5}
	for i, m := range inv.Members {
		assert.Equal(t, wantIDs[i], m.ID)
		assert.Equal(t, fmt.Sprintf("Switch %d", wantIDs[i]), m.EntName)
	}
	assert.Equal(t, "SN0000000001", inv.Members[0].Serial)
	assert.Equal(t, "SN0000000027", inv.Members[3].Serial)
}

// End-to-end on the same fixture: the NetBox-visible symptoms of #458 —
// vc_position numbering and member device naming — must be correct.
// Mirrors TestTranslateAsStack_JunosQFX_4MemberVC (4-member shape) and
// TestTranslateAsStack_CiscoStackWiseVirtual_EmitsVCAndMember
// (wrapped-container shape). TranslateAsStack does NOT set VcPosition on
// the master, and a 4-member stack emits master + 3 member Devices.
func TestTranslateAsStack_ZeroBasedParentRelStack(t *testing.T) {
	logger := slog.Default()
	master := &diode.Device{
		Name: strPtr("stack.example"),
		Site: &diode.Site{Name: strPtr("dc1")},
		DeviceType: &diode.DeviceType{
			Model:        strPtr("Model-48P"),
			Manufacturer: &diode.Manufacturer{Name: strPtr("Example")},
		},
	}
	entities := []diode.Entity{master}

	out := TranslateAsStack(entities, fixtureZeroBasedParentRelWrappedStack(), nil, nil, "", ModelNotPinned, logger)

	var vc *diode.VirtualChassis
	var members []*diode.Device
	for _, e := range out {
		switch v := e.(type) {
		case *diode.VirtualChassis:
			vc = v
		case *diode.Device:
			if v != master {
				members = append(members, v)
			}
		}
	}
	assert.NotNil(t, vc, "4-member stack must emit a VirtualChassis")

	// Master: serial from the lowest-id chassis row, no VcPosition.
	assert.Equal(t, "SN0000000001", *master.Serial)
	assert.Nil(t, master.VcPosition)

	// Exactly 3 non-master member Devices with vc_position 2, 4, 5 and
	// the "{vcName}-{id}" naming convention.
	require.Len(t, members, 3, "4-member stack -> master + 3 member Devices")
	wantPositions := []int64{2, 4, 5}
	for i, m := range members {
		assert.Equal(t, wantPositions[i], *m.VcPosition)
		assert.Equal(t, fmt.Sprintf("stack.example-%d", wantPositions[i]), *m.Name)
	}

	// The class=11 container row ("Stack") must never become a Device.
	for _, e := range out {
		if d, ok := e.(*diode.Device); ok {
			assert.NotEqual(t, "Stack", strDeref(d.Name))
		}
	}
}

func TestAssignMemberIDs_PrelTierAllPositiveDistinct(t *testing.T) {
	members := []ChassisMember{
		{ParentRelPos: 2, EntName: "Switch 9"},
		{ParentRelPos: 5, EntName: "Switch 1"},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 2, members[0].ID, "prel wins over conflicting names when whole set is usable")
	assert.Equal(t, 5, members[1].ID)
}

func TestAssignMemberIDs_ZeroInPrelSetFallsToNames(t *testing.T) {
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "Switch 1"},
		{ParentRelPos: 1, EntName: "Switch 2"},
		{ParentRelPos: 2, EntName: "Switch 3"},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, []int{1, 2, 3}, []int{members[0].ID, members[1].ID, members[2].ID},
		"a set containing prel=0 must use one scheme for ALL members, not mix tiers")
}

func TestAssignMemberIDs_DuplicatePrelFallsToNames(t *testing.T) {
	members := []ChassisMember{
		{ParentRelPos: 1, EntName: "Member 3"},
		{ParentRelPos: 1, EntName: "Member 7"},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 3, members[0].ID)
	assert.Equal(t, 7, members[1].ID)
}

func TestAssignMemberIDs_NamesAllowZero(t *testing.T) {
	// FPC-style members are genuinely zero-numbered; id 0 must survive.
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "FPC 0"},
		{ParentRelPos: 0, EntName: "FPC 1"},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 0, members[0].ID)
	assert.Equal(t, 1, members[1].ID)
}

func TestAssignMemberIDs_AmbiguousPrelWithoutNamesKeepsCollision(t *testing.T) {
	// Duplicate positive prel and no usable names: the device asserts two
	// rows at one position. assignMemberIDs must KEEP the colliding ids so
	// extractInventory's ambiguity dedup refuses the rows (it must never
	// silently renumber them via ordinal — that would mis-attribute
	// ifName-routed interfaces).
	members := []ChassisMember{
		{ParentRelPos: 1, EntName: ""},
		{ParentRelPos: 1, EntName: ""},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 1, members[0].ID)
	assert.Equal(t, 1, members[1].ID)
}

func TestAssignMemberIDs_RejectedPrelValuesAreAbandonedNotRebased(t *testing.T) {
	// Pins the design choice: a rejected prel tier is ABANDONED — a future
	// "shift zero-based prel by +1" heuristic would yield {1,2} here and
	// must fail this test. Names win with their own values.
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "Member 5"},
		{ParentRelPos: 1, EntName: "Member 7"},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 5, members[0].ID)
	assert.Equal(t, 7, members[1].ID)
}

func TestAssignMemberIDs_NameFormats(t *testing.T) {
	// Name-parse variety preserved from the deleted per-member tests.
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "Virtual Chassis Member 3"},
		{ParentRelPos: 0, EntName: "Chassis 12"},
		{ParentRelPos: 0, EntName: "Member 7"},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 3, members[0].ID)
	assert.Equal(t, 12, members[1].ID)
	assert.Equal(t, 7, members[2].ID)
}

func TestAssignMemberIDs_SingleMember(t *testing.T) {
	members := []ChassisMember{{ParentRelPos: 0, EntName: "Chassis"}}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 1, members[0].ID)
}

func TestAssignMemberIDs_PartialNamesDiscardedWithWarn(t *testing.T) {
	// One numbered name + one blank: per-member mixing is the #458 bug
	// class, so the name signal is discarded set-wide (ordinal wins) — but
	// loudly, because the surviving assignment may cross-wire ifName
	// routing.
	logs := &strings.Builder{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "Switch 2"},
		{ParentRelPos: 0, EntName: ""},
	}
	assignMemberIDs(members, logger)
	assert.Equal(t, 1, members[0].ID)
	assert.Equal(t, 2, members[1].ID)
	assert.Contains(t, logs.String(), "ignoring name signal set-wide")
}

func TestAssignMemberIDs_ZeroBasedPrelLogsInfoWhenNamesRescue(t *testing.T) {
	// Names rescuing a zero-based prel column is the normal corrected path
	// for issue #458 devices: logged at INFO (TextHandler default level
	// emits Info), never WARN — this device now works correctly.
	logs := &strings.Builder{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "Switch 1"},
		{ParentRelPos: 1, EntName: "Switch 2"},
	}
	assignMemberIDs(members, logger)
	assert.Contains(t, logs.String(), "entPhysicalParentRelPos unusable set-wide")
	assert.NotContains(t, logs.String(), "level=WARN")
}

func TestAssignMemberIDs_ZeroWithDuplicatePositivesUsesOrdinal(t *testing.T) {
	// Design choice pinned: ANY <=0 value marks the whole prel column
	// untrustworthy (prelAbsent) — duplicates inside a zero-containing set
	// carry no position signal, so with no usable names the set gets
	// ordinal ids rather than ambiguity refusal.
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: ""},
		{ParentRelPos: 2, EntName: ""},
		{ParentRelPos: 2, EntName: ""},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, []int{1, 2, 3}, []int{members[0].ID, members[1].ID, members[2].ID})
}

func TestAssignMemberIDs_DuplicateNamesWithoutPrelKeptForRefusal(t *testing.T) {
	// Full-coverage but duplicated name numbers with no positional signal:
	// the device asserts the same member number twice. Keep the colliding
	// ids so extractInventory's ambiguity dedup refuses the rows — never
	// silently renumber them via ordinal (that would cross-wire
	// ifName-routed interfaces).
	logs := &strings.Builder{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "Slot 1"},
		{ParentRelPos: 0, EntName: "Slot 1"},
	}
	assignMemberIDs(members, logger)
	assert.Equal(t, 1, members[0].ID)
	assert.Equal(t, 1, members[1].ID)
	assert.Contains(t, logs.String(), "duplicate entPhysicalName numbers")
}

func TestAssignMemberIDs_OrdinalFallback(t *testing.T) {
	// No usable prel set (dup zeros), no usable names (one lacks a trailing
	// int) -> ordinal 1..N in slice (entPhysicalIndex) order for ALL members.
	members := []ChassisMember{
		{ParentRelPos: 0, EntName: "Chassis"},
		{ParentRelPos: 0, EntName: "Chassis 7"},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 1, members[0].ID)
	assert.Equal(t, 2, members[1].ID)
}

// --- descendant tier ---

func TestAssignMemberIDs_DescendantTierResolvesAmbiguousPrel(t *testing.T) {
	// The reported shape: duplicate positive prel, no names, but the ports in
	// each chassis's subtree number their owner. The tier resolves what would
	// otherwise be refused, so the stack survives instead of collapsing.
	members := []ChassisMember{
		{EntPhysicalIndex: "101001", ParentRelPos: 1, EntName: "Chassis", DescendantIDs: []int{1}},
		{EntPhysicalIndex: "201001", ParentRelPos: 1, EntName: "Chassis", DescendantIDs: []int{2}},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 1, members[0].ID)
	assert.Equal(t, 2, members[1].ID)
}

func TestAssignMemberIDs_DescendantTierAcceptsWalkOrderUnrelatedToMemberOrder(t *testing.T) {
	// An agent may enumerate chassis rows in stack-join order, so the
	// lowest-index row need not be member 1. extractInventory re-sorts by id,
	// so this must be numbered, not refused.
	members := []ChassisMember{
		{EntPhysicalIndex: "1", ParentRelPos: 1, EntName: "Chassis", DescendantIDs: []int{2}},
		{EntPhysicalIndex: "1000", ParentRelPos: 1, EntName: "Chassis", DescendantIDs: []int{1}},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 2, members[0].ID)
	assert.Equal(t, 1, members[1].ID)
}

func TestAssignMemberIDs_DescendantTierPreemptsOrdinalOnGappedSet(t *testing.T) {
	// A stack missing member 3. Ordinal would number these 1,2 and silently
	// mis-name the second device; the containment tree reports 2 and 4.
	members := []ChassisMember{
		{EntPhysicalIndex: "201001", ParentRelPos: 0, EntName: "Chassis", DescendantIDs: []int{2}},
		{EntPhysicalIndex: "401001", ParentRelPos: 0, EntName: "Chassis", DescendantIDs: []int{4}},
	}
	assignMemberIDs(members, slog.Default())
	assert.Equal(t, 2, members[0].ID)
	assert.Equal(t, 4, members[1].ID)
}

func TestAssignMemberIDs_DescendantTierDeclineKeepsRefusal(t *testing.T) {
	// Every decline must leave the pre-existing outcome untouched. With
	// ambiguous prel that means the colliding ids survive for the caller's
	// ambiguity dedup — the tier may rescue, never weaken.
	cases := []struct {
		name    string
		members []ChassisMember
	}{
		{"member contradicts itself", []ChassisMember{
			{ParentRelPos: 1, DescendantIDs: []int{1, 2}},
			{ParentRelPos: 1, DescendantIDs: []int{2}},
		}},
		{"two members claim one number", []ChassisMember{
			{ParentRelPos: 1, DescendantIDs: []int{2}},
			{ParentRelPos: 1, DescendantIDs: []int{2}},
		}},
		{"zero is a slot, not a member", []ChassisMember{
			{ParentRelPos: 1, DescendantIDs: []int{0}},
			{ParentRelPos: 1, DescendantIDs: []int{1}},
		}},
		{"one member has no numbered ports", []ChassisMember{
			{ParentRelPos: 1, DescendantIDs: []int{1}},
			{ParentRelPos: 1},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assignMemberIDs(tc.members, slog.Default())
			assert.Equal(t, 1, tc.members[0].ID)
			assert.Equal(t, 1, tc.members[1].ID, "colliding ids must survive for the refusal")
		})
	}
}

func TestAssignMemberIDs_DescendantTierLogsInfoOnSuccessAndWarnOnConflict(t *testing.T) {
	// A rescue is the device working correctly: Info, matching the name-tier
	// rescue precedent. A contradictory signal is a discarded PRESENT signal,
	// so it warns AND names the sets, since a silent decline is the hardest
	// outcome to diagnose remotely.
	logs := &strings.Builder{}
	assignMemberIDs([]ChassisMember{
		{EntPhysicalIndex: "101001", ParentRelPos: 1, DescendantIDs: []int{1}},
		{EntPhysicalIndex: "201001", ParentRelPos: 1, DescendantIDs: []int{2}},
	}, slog.New(slog.NewTextHandler(logs, nil)))
	assert.Contains(t, logs.String(), "descendant-derived ids")
	assert.NotContains(t, logs.String(), "level=WARN")

	conflict := &strings.Builder{}
	assignMemberIDs([]ChassisMember{
		{EntPhysicalIndex: "101001", ParentRelPos: 1, DescendantIDs: []int{1, 2}},
		{EntPhysicalIndex: "201001", ParentRelPos: 1, DescendantIDs: []int{2}},
	}, slog.New(slog.NewTextHandler(conflict, nil)))
	assert.Contains(t, conflict.String(), "rejected as contradictory")
	assert.Contains(t, conflict.String(), "101001=[1 2]")

	// Having NO port descendants is the overwhelmingly common case — every
	// stack resolved by prel or name reaches this code with nil sets — so it
	// must stay silent, or the tier would warn on healthy devices forever.
	absent := &strings.Builder{}
	assignMemberIDs([]ChassisMember{
		{EntPhysicalIndex: "101001", ParentRelPos: 1},
		{EntPhysicalIndex: "201001", ParentRelPos: 1},
	}, slog.New(slog.NewTextHandler(absent, nil)))
	assert.NotContains(t, absent.String(), "rejected as contradictory")

	// A conflict that still ends in a working stack (ordinal) is Debug, not
	// Warn: the outcome did not change, so a per-poll Warn is noise.
	ordinal := &strings.Builder{}
	assignMemberIDs([]ChassisMember{
		{EntPhysicalIndex: "101001", ParentRelPos: 0, DescendantIDs: []int{1}},
		{EntPhysicalIndex: "201001", ParentRelPos: 0, DescendantIDs: []int{1}},
	}, slog.New(slog.NewTextHandler(ordinal, nil)))
	assert.NotContains(t, ordinal.String(), "level=WARN")
}

// --- descendant collection ---

func TestCollectDescendantIDs_TraversesNonPortRowsToReachPorts(t *testing.T) {
	// The property that decides whether the fix works at all. Ports are NOT
	// direct children of a chassis — the chain is port -> module -> chassis —
	// so filtering on class during TRAVERSAL (rather than only when
	// collecting) returns an empty set for every member and silently declines
	// the tier on the very devices this exists to fix.
	oids := fixtureIndistinctChassisRowsStack()
	members := []ChassisMember{
		{EntPhysicalIndex: "101001"},
		{EntPhysicalIndex: "201001"},
	}
	collectDescendantIDs(members, oids)
	assert.Equal(t, []int{1}, members[0].DescendantIDs)
	assert.Equal(t, []int{2}, members[1].DescendantIDs)
}

func TestCollectDescendantIDs_StopsAtAnyChassisRowNotOnlyMembers(t *testing.T) {
	// A class=3 row excluded from the member set (here: no serial) must still
	// terminate the walk. Descending through it would merge a rejected
	// sibling's ports into this member and veto an otherwise-clean device.
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.100": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.100": {Value: "3"},
		// Own port -> 1.
		".1.3.6.1.2.1.47.1.1.1.1.4.110": {Value: "100"},
		".1.3.6.1.2.1.47.1.1.1.1.5.110": {Value: "10"},
		".1.3.6.1.2.1.47.1.1.1.1.7.110": {Value: "1/1/1"},
		// Nested serial-less chassis whose port claims member 9.
		".1.3.6.1.2.1.47.1.1.1.1.4.150": {Value: "100"},
		".1.3.6.1.2.1.47.1.1.1.1.5.150": {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.4.160": {Value: "150"},
		".1.3.6.1.2.1.47.1.1.1.1.5.160": {Value: "10"},
		".1.3.6.1.2.1.47.1.1.1.1.7.160": {Value: "9/1/1"},
		// Second member, so the multi-member gate opens.
		".1.3.6.1.2.1.47.1.1.1.1.4.200": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.200": {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.4.210": {Value: "200"},
		".1.3.6.1.2.1.47.1.1.1.1.5.210": {Value: "10"},
		".1.3.6.1.2.1.47.1.1.1.1.7.210": {Value: "2/1/1"},
	}
	members := []ChassisMember{{EntPhysicalIndex: "100"}, {EntPhysicalIndex: "200"}}
	collectDescendantIDs(members, oids)
	assert.Equal(t, []int{1}, members[0].DescendantIDs, "9/1/1 lives behind another chassis row")
	assert.Equal(t, []int{2}, members[1].DescendantIDs)
}

func TestCollectDescendantIDs_SkipsSingleMemberSets(t *testing.T) {
	// A lone member trivially satisfies the tier's predicate, so collecting
	// for it would let a subtree renumber the single surviving chassis of a
	// partially-reporting stack.
	oids := fixtureSingleMemberWrappedStack()
	members := []ChassisMember{{EntPhysicalIndex: "101001"}}
	collectDescendantIDs(members, oids)
	assert.Nil(t, members[0].DescendantIDs)
}

func TestCollectDescendantIDs_StandaloneTargetDoesNotBuildContainmentIndex(t *testing.T) {
	// The containment index scans the whole oids map, so it must be built only
	// after the multi-member check — otherwise every plain switch in a fleet
	// pays for it on every poll. Compare a large standalone inventory against
	// the same map with the chassis row removed: neither reaches the walk, so
	// allocations must not scale with the map.
	big := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.7.1":  {Value: "Chassis"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "SN0000000001"},
	}
	for i := 2; i < 2000; i++ {
		idx := strconv.Itoa(i)
		big[".1.3.6.1.2.1.47.1.1.1.1.4."+idx] = Value{Value: "1"}
		big[".1.3.6.1.2.1.47.1.1.1.1.5."+idx] = Value{Value: "10"}
		big[".1.3.6.1.2.1.47.1.1.1.1.7."+idx] = Value{Value: "1/1/" + idx}
	}
	members := []ChassisMember{{EntPhysicalIndex: "1"}}
	allocs := testing.AllocsPerRun(20, func() { collectDescendantIDs(members, big) })
	assert.Zero(t, allocs, "a single-member set must not build the containment index")
	assert.Nil(t, members[0].DescendantIDs)
}

func TestCollectDescendantIDs_IgnoresDecoratedAndNonPortNames(t *testing.T) {
	// Sensors and fans carry the member number inside a longer string
	// ("RPM sensor for fan Tray-2/1/1"); the anchor rejects them, and they are
	// not ports either. Only the port rows contribute.
	oids := fixtureIndistinctChassisRowsStack()
	// A module row named like a port must still not be collected.
	oids[".1.3.6.1.2.1.47.1.1.1.1.4.199999"] = Value{Value: "101001"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.5.199999"] = Value{Value: "9"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.7.199999"] = Value{Value: "7/1/1"}
	members := []ChassisMember{{EntPhysicalIndex: "101001"}, {EntPhysicalIndex: "201001"}}
	collectDescendantIDs(members, oids)
	assert.Equal(t, []int{1}, members[0].DescendantIDs)
}

func TestExtractInventory_SlotNumberedPortsDeclineRatherThanBecomeMemberIDs(t *testing.T) {
	// The leading field of a port name is not always a member number — on a
	// modular chassis it is a local slot. The distinctness requirement is what
	// keeps that from being mistaken for a member id: identical chassis each
	// populated in their own slot 1 both yield {1}, which collides and declines
	// the tier, leaving the pre-existing outcome (here: refusal) untouched.
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.1.5.0": {Value: "modular.example"},
	}
	for member := 1; member <= 2; member++ {
		chassis := fmt.Sprintf("%d0000", member)
		module := fmt.Sprintf("%d1000", member)
		set := func(col int, idx, val string) {
			oids[fmt.Sprintf(".1.3.6.1.2.1.47.1.1.1.1.%d.%s", col, idx)] = Value{Value: val}
		}
		set(4, chassis, "0")
		set(5, chassis, "3")
		set(6, chassis, "1") // duplicate positive position on both rows
		set(7, chassis, "Chassis")
		set(11, chassis, fmt.Sprintf("SN0000000%03d", member))
		set(4, module, chassis)
		set(5, module, "9")
		set(7, module, "1/1") // slot 1 on BOTH chassis
		for port := 1; port <= 2; port++ {
			idx := fmt.Sprintf("%d2%03d", member, port)
			set(4, idx, module)
			set(5, idx, "10")
			set(7, idx, fmt.Sprintf("1/1/%d", port)) // slot-prefixed, not member-prefixed
		}
	}
	inv := extractInventory(oids, slog.Default())
	assert.Empty(t, inv.Members, "slot numbers must not be adopted as member ids")
	assert.Len(t, inv.DroppedIDs, 1, "the pre-existing ambiguity refusal still fires")
}

func TestCollectDescendantIDs_LeadingNumberMustBeAnchored(t *testing.T) {
	// Vendor-style port names embed a slash-number that is NOT a member
	// ("GigabitEthernet1/0/1"). An unanchored pattern would read 1 out of both
	// members' ports and either mis-number them or veto a device that should
	// simply have declined.
	oids := ObjectIDValueMap{}
	for _, m := range []struct{ chassis, port, name string }{
		{"100", "110", "GigabitEthernet1/0/1"},
		{"200", "210", "GigabitEthernet2/0/1"},
	} {
		oids[".1.3.6.1.2.1.47.1.1.1.1.4."+m.chassis] = Value{Value: "0"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.5."+m.chassis] = Value{Value: "3"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.4."+m.port] = Value{Value: m.chassis}
		oids[".1.3.6.1.2.1.47.1.1.1.1.5."+m.port] = Value{Value: "10"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.7."+m.port] = Value{Value: m.name}
	}
	members := []ChassisMember{{EntPhysicalIndex: "100"}, {EntPhysicalIndex: "200"}}
	collectDescendantIDs(members, oids)
	assert.Nil(t, members[0].DescendantIDs)
	assert.Nil(t, members[1].DescendantIDs)
}

func TestCollectDescendantIDs_StopsAtNestedStackRow(t *testing.T) {
	// The stop covers class 11 as well as class 3. A stack container reported
	// INSIDE a chassis subtree must not have its ports absorbed by the chassis
	// that contains it.
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.100": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.100": {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.4.110": {Value: "100"},
		".1.3.6.1.2.1.47.1.1.1.1.5.110": {Value: "10"},
		".1.3.6.1.2.1.47.1.1.1.1.7.110": {Value: "1/1/1"},
		// Nested stack container under member 1, owning a port of its own.
		".1.3.6.1.2.1.47.1.1.1.1.4.150": {Value: "100"},
		".1.3.6.1.2.1.47.1.1.1.1.5.150": {Value: "11"},
		".1.3.6.1.2.1.47.1.1.1.1.4.160": {Value: "150"},
		".1.3.6.1.2.1.47.1.1.1.1.5.160": {Value: "10"},
		".1.3.6.1.2.1.47.1.1.1.1.7.160": {Value: "7/1/1"},
		".1.3.6.1.2.1.47.1.1.1.1.4.200": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.200": {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.4.210": {Value: "200"},
		".1.3.6.1.2.1.47.1.1.1.1.5.210": {Value: "10"},
		".1.3.6.1.2.1.47.1.1.1.1.7.210": {Value: "2/1/1"},
	}
	members := []ChassisMember{{EntPhysicalIndex: "100"}, {EntPhysicalIndex: "200"}}
	collectDescendantIDs(members, oids)
	assert.Equal(t, []int{1}, members[0].DescendantIDs, "7/1/1 lives behind a nested stack row")
	assert.Equal(t, []int{2}, members[1].DescendantIDs)
}

func TestCollectDescendantIDs_ToleratesNULPaddedValues(t *testing.T) {
	// Many agents NUL-pad DisplayStrings. The containment keys and the class
	// lookups must be sanitized the same way the chassis extractor sanitizes
	// them, or the parent key never matches and the subtree reads as empty.
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.100": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.100": {Value: "3\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.4.110": {Value: "100\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.5.110": {Value: "10\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.7.110": {Value: "1/1/1\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.4.200": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.200": {Value: "3\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.4.210": {Value: "200\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.5.210": {Value: "10\x00"},
		".1.3.6.1.2.1.47.1.1.1.1.7.210": {Value: "2/1/1\x00"},
	}
	members := []ChassisMember{{EntPhysicalIndex: "100"}, {EntPhysicalIndex: "200"}}
	collectDescendantIDs(members, oids)
	assert.Equal(t, []int{1}, members[0].DescendantIDs)
	assert.Equal(t, []int{2}, members[1].DescendantIDs)
}

func TestCollectDescendantIDs_TerminatesOnContainmentCycle(t *testing.T) {
	// A malformed agent can report a containment cycle. The walk must not spin.
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.100": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.100": {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.4.110": {Value: "100"},
		".1.3.6.1.2.1.47.1.1.1.1.5.110": {Value: "9"},
		".1.3.6.1.2.1.47.1.1.1.1.4.120": {Value: "110"},
		".1.3.6.1.2.1.47.1.1.1.1.5.120": {Value: "10"},
		".1.3.6.1.2.1.47.1.1.1.1.7.120": {Value: "1/1/1"},
		".1.3.6.1.2.1.47.1.1.1.1.4.200": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.200": {Value: "3"},
	}
	// 110's child 130 points back at 110's parent chain.
	oids[".1.3.6.1.2.1.47.1.1.1.1.4.130"] = Value{Value: "120"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.5.130"] = Value{Value: "9"}
	children := childIndexFromOIDs(oids)
	children["130"] = append(children["130"], "110") // cycle
	members := []ChassisMember{{EntPhysicalIndex: "100"}, {EntPhysicalIndex: "200"}}
	assert.NotPanics(t, func() { collectDescendantIDsFrom(members, oids, children) })
	assert.Equal(t, []int{1}, members[0].DescendantIDs)
}

// TestTranslateAsStack_MemberNameTemplate covers the end the operator sees:
// a custom template renames the member Devices and nothing else.
//
// The template is what lets discovery land on members an operator
// pre-created under their own convention, since NetBox matches a member by
// name + site ahead of virtual_chassis + vc_position.
func TestTranslateAsStack_MemberNameTemplate(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	build := func(tmpl string) (master *diode.Device, members []*diode.Device, vc *diode.VirtualChassis) {
		master = &diode.Device{Name: strPtr("3850-stack"), Site: &diode.Site{Name: strPtr("dc1")}}
		out := TranslateAsStack([]diode.Entity{master}, fixtureCisco3850TwoMemberStack(), nil, nil, tmpl, ModelNotPinned, logger)
		for _, e := range out {
			switch v := e.(type) {
			case *diode.Device:
				if v.VcPosition != nil {
					members = append(members, v)
				}
			case *diode.VirtualChassis:
				vc = v
			}
		}
		return master, members, vc
	}

	t.Run("custom template renames members", func(t *testing.T) {
		master, members, vc := build("{name}-css{id}")
		require.Len(t, members, 1)
		require.NotNil(t, members[0].Name)
		assert.Equal(t, "3850-stack-css2", *members[0].Name)

		// The master and the chassis keep the discovered name. Templating
		// the master is device-discovery's behaviour, not this backend's,
		// and changing it here would rename every existing stack master.
		require.NotNil(t, master.Name)
		assert.Equal(t, "3850-stack", *master.Name, "the master is not templated")
		require.NotNil(t, vc)
		require.NotNil(t, vc.Name)
		assert.Equal(t, "3850-stack", *vc.Name, "nor is the virtual chassis")
	})

	t.Run("empty template keeps the shipped naming", func(t *testing.T) {
		_, members, _ := build("")
		require.Len(t, members, 1)
		require.NotNil(t, members[0].Name)
		assert.Equal(t, "3850-stack-2", *members[0].Name,
			"an operator who sets nothing must see no change")
	})
}

// chassisModelSysObjectID is under enterprise 9, one of chassisModelVendors.
const chassisModelSysObjectID = ".1.3.6.1.4.1.9.1.1"

// standaloneWithModel is one chassis row reporting model as its
// entPhysicalModelName, under a master whose device type came from the
// sysObjectID lookup of a vendor whose chassis rows name the part.
func standaloneWithModel(model string) (*diode.Device, []diode.Entity, ObjectIDValueMap) {
	mfg := &diode.Manufacturer{Name: strPtr("VendorA")}
	master := &diode.Device{
		Name:       strPtr("standalone"),
		DeviceType: &diode.DeviceType{Model: strPtr("vendorProductName48"), Manufacturer: mfg},
	}
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.47.1.1.1.1.4.1":  {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1":  {Value: "3"},
		".1.3.6.1.2.1.47.1.1.1.1.11.1": {Value: "SN0001"},
		".1.3.6.1.2.1.47.1.1.1.1.13.1": {Value: model},
		oidSysObjectIDScalar:           {Value: chassisModelSysObjectID},
	}
	return master, []diode.Entity{master}, oids
}

func TestTranslateAsStack_StandaloneTakesChassisModel(t *testing.T) {
	master, entities, oids := standaloneWithModel("PN-48P-A ")
	mfg := master.DeviceType.Manufacturer

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

	require.NotNil(t, master.DeviceType)
	assert.Equal(t, "PN-48P-A", *master.DeviceType.Model,
		"a standalone device takes its chassis model, as every stack member does")
	assert.Same(t, mfg, master.DeviceType.Manufacturer, "the looked-up manufacturer is kept")
}

func TestTranslateAsStack_StandalonePinnedModelWins(t *testing.T) {
	master, entities, oids := standaloneWithModel("PN-48P-A")

	TranslateAsStack(entities, oids, nil, nil, "", ModelPinnedByDefaults, slog.Default())

	assert.Equal(t, "vendorProductName48", *master.DeviceType.Model,
		"an operator-set device model is never replaced")
}

func TestTranslateAsStack_StandaloneUnusableChassisModelKeepsLookup(t *testing.T) {
	unusable := []string{"", "   ", "bad\x01model", "\xff\xfe", strings.Repeat("M", 101), strings.Repeat("é", 101)}
	for placeholder := range chassisModelPlaceholders {
		unusable = append(unusable, placeholder, strings.ToUpper(placeholder))
	}
	for _, model := range unusable {
		master, entities, oids := standaloneWithModel(model)

		TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

		assert.Equal(t, "vendorProductName48", *master.DeviceType.Model, "chassis model %q", model)
	}
}

func TestTranslateAsStack_StandaloneWithoutDeviceTypeStaysWithout(t *testing.T) {
	master, entities, oids := standaloneWithModel("PN-48P-A")
	master.DeviceType = nil

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

	assert.Nil(t, master.DeviceType, "no device type is invented without a manufacturer")
}

func TestTranslateAsStack_StandaloneChassisModelAtNetBoxLimit(t *testing.T) {
	for _, model := range []string{strings.Repeat("M", 100), strings.Repeat("é", 100)} {
		master, entities, oids := standaloneWithModel(model)

		TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

		assert.Equal(t, model, *master.DeviceType.Model, "NetBox's 100-character model column still fits")
	}
}

func TestTranslateAsStack_StandaloneOtherVendorsKeepLookup(t *testing.T) {
	for _, sysObjectID := range []string{
		".1.3.6.1.4.1.99999.1.1",  // an enterprise not in chassisModelVendors
		".1.3.6.1.4.1.90.1.1",     // shares a leading digit with an allowed one
		".1.3.6.1.4.1.11.2.3.9.1", // another product line of an allowed enterprise
		".1.3.6.1.4.1.11.2.3.70",  // shares a leading digit within an allowed arc
		".1.3.6.1.4.1.11",         // the enterprise alone
		"9.1.1",                   // an allowed arc without the enterprises prefix
		".1.3.6.1.4.1",            // no enterprise arc
		".1.3.6.1.2.1.9.1.1",      // not under enterprises
		"",
	} {
		master, entities, oids := standaloneWithModel("PN-48P-A")
		oids[oidSysObjectIDScalar] = Value{Value: sysObjectID}

		TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

		assert.Equal(t, "vendorProductName48", *master.DeviceType.Model, "sysObjectID %q", sysObjectID)
	}
	master, entities, oids := standaloneWithModel("PN-48P-A")
	delete(oids, oidSysObjectIDScalar)
	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())
	assert.Equal(t, "vendorProductName48", *master.DeviceType.Model, "no sysObjectID walked")
}

func TestTranslateAsStack_EveryChassisModelVendorTakesChassisModel(t *testing.T) {
	assert.ElementsMatch(t, []string{
		"9", "11.2.3.7", "25461", "30065", "47196",
		"12356.101.1",
		"171.10.70", "171.10.118", "171.10.119", "171.10.133", "171.10.137", "171.10.141",
	}, chassisModelVendors, "widening the list needs recorded walks showing part numbers in the chassis row")
	for _, arc := range chassisModelVendors {
		master, entities, oids := standaloneWithModel("PN-48P-A")
		oids[oidSysObjectIDScalar] = Value{Value: "1.3.6.1.4.1." + arc + ".1"}

		TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

		assert.Equal(t, "PN-48P-A", *master.DeviceType.Model, "arc %s", arc)
	}
}

// standaloneUnder runs one standalone chassis row reporting model under
// sysObjectID oid and returns the device's model.
func standaloneUnder(oid, model string) string {
	master, entities, oids := standaloneWithModel(model)
	oids[oidSysObjectIDScalar] = Value{Value: oid}
	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())
	return *master.DeviceType.Model
}

// FortiGate chassis rows spell the model with underscores; Fortinet's
// orderable form, which catalogs record, uses FG- and hyphens. The values are
// the recorded ones, by FortiGate, FortiGate Rugged and FortiWiFi.
func TestTranslateAsStack_FortiGateModelTakesTheOrderableForm(t *testing.T) {
	for raw, want := range map[string]string{
		"FGT_100E":     "FG-100E",
		"FGT_1500D":    "FG-1500D",
		"FGT_60F":      "FG-60F",
		"FGR_60F_3G4G": "FGR-60F-3G4G",
		"FWF_60D":      "FWF-60D",
		"FG-101E":      "FG-101E",
	} {
		assert.Equal(t, want, standaloneUnder(".1.3.6.1.4.1.12356.101.1.644", raw), raw)
	}
}

// A virtual FortiGate reports its platform, not hardware, and the lookup's
// name carries its licence tier, so the lookup keeps it.
func TestTranslateAsStack_FortiGateVirtualPlatformKeepsLookup(t *testing.T) {
	for _, raw := range []string{"FGT_VM64", "FGT_VM64_KVM", "FGT_ARM64_AWS", "FFW_VM64"} {
		assert.Equal(t, "vendorProductName48", standaloneUnder(".1.3.6.1.4.1.12356.101.1.80001", raw), raw)
	}
}

// One sysObjectID stands for every size of a FortiGate chassis system, so a
// row naming the family could put each size on one type.
func TestTranslateAsStack_FortiGateChassisFamiliesKeepLookup(t *testing.T) {
	for oid, raw := range map[string]string{
		".1.3.6.1.4.1.12356.101.1.60001": "FGT_6000F",
		".1.3.6.1.4.1.12356.101.1.70001": "FGT_7000E",
		".1.3.6.1.4.1.12356.101.1.71201": "FGT_7000F",
	} {
		assert.Equal(t, "vendorProductName48", standaloneUnder(oid, raw), oid)
	}
	assert.Equal(t, "FG-6001F", standaloneUnder(".1.3.6.1.4.1.12356.101.1.600010", "FGT_6001F"),
		"only the family arcs themselves are left out")
}

// The rewrite is Fortinet's spelling; other vendors' values are taken as reported.
func TestTranslateAsStack_OnlyFortinetModelsAreRewritten(t *testing.T) {
	assert.Equal(t, "PN_48P_A", standaloneUnder(chassisModelSysObjectID, "PN_48P_A"))
	assert.Equal(t, "FGT_48P_A", standaloneUnder(".1.3.6.1.4.1.171.10.137.2.1", "FGT_48P_A"))
}

// D-Link switch families whose walks report the orderable model; others under
// 171.10, such as the DES-7200, a Ruijie OEM, keep the lookup.
func TestTranslateAsStack_DLinkRecordedFamiliesOnly(t *testing.T) {
	for oid, raw := range map[string]string{
		".1.3.6.1.4.1.171.10.137.2.1":  "DGS-1510-28",
		".1.3.6.1.4.1.171.10.141.4.1":  "DGS-1510-28X/ME",
		".1.3.6.1.4.1.171.10.133.10.2": "DGS-3000-28X",
		".1.3.6.1.4.1.171.10.119.1":    "DGS-3420-28TC",
		".1.3.6.1.4.1.171.10.118.2":    "DGS-3620-28SC",
		".1.3.6.1.4.1.171.10.70.8":     "DGS-3627G",
	} {
		assert.Equal(t, raw, standaloneUnder(oid, raw), oid)
	}
	assert.Equal(t, "vendorProductName48", standaloneUnder(".1.3.6.1.4.1.171.10.97.1", "DES-7210"))
	assert.Equal(t, "vendorProductName48", standaloneUnder(".1.3.6.1.4.1.171.10.153.1", "WS6-DGS-1210-52/F1"))
}

// Product lines left out pending real captures keep the lookup, even when the
// chassis row names the part. These walks are synthetic: Juniper reports no
// usable chassis row on recorded walks, Dell OS10 has one recording, and
// Extreme, Force10 and Huawei recordings show truncated, internal or empty values.
func TestTranslateAsStack_LeftOutProductLinesKeepLookup(t *testing.T) {
	for oid, raw := range map[string]string{
		".1.3.6.1.4.1.2636.1.1.1.2.63":           "EX4300-48T",
		".1.3.6.1.4.1.674.11000.5000.100.2.1.21": "S5248F-ON",
		".1.3.6.1.4.1.1916.2.343":                "X435-24P-4S",
		".1.3.6.1.4.1.6027.1.3.14":               "S4810",
		".1.3.6.1.4.1.2011.2.23.707":             "S5735-L24T4S-A",
		".1.3.6.1.4.1.35265.1.43":                "MES2124",
	} {
		assert.Equal(t, "vendorProductName48", standaloneUnder(oid, raw), oid)
	}
}

func TestTranslateAsStack_StandalonePaddedSysObjectIDStillMatches(t *testing.T) {
	master, entities, oids := standaloneWithModel("PN-48P-A")
	oids[oidSysObjectIDScalar] = Value{Value: " " + chassisModelSysObjectID + "\x00"}

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

	assert.Equal(t, "PN-48P-A", *master.DeviceType.Model)
	assert.Equal(t, chassisModelSysObjectID, sysObjectID(oids))
}

// A chassis row with no serial is not a stack member, but on a standalone
// device it still names the part: ENTITY-MIB allows an empty serial.
func TestTranslateAsStack_StandaloneWithoutSerialTakesChassisModel(t *testing.T) {
	for name, drop := range map[string]func(ObjectIDValueMap){
		"empty serial":  func(o ObjectIDValueMap) { o[".1.3.6.1.2.1.47.1.1.1.1.11.1"] = Value{Value: "  "} },
		"serial absent": func(o ObjectIDValueMap) { delete(o, ".1.3.6.1.2.1.47.1.1.1.1.11.1") },
	} {
		t.Run(name, func(t *testing.T) {
			master, entities, oids := standaloneWithModel("PN-48P-A")
			drop(oids)

			TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

			assert.Equal(t, "PN-48P-A", *master.DeviceType.Model)
			assert.Nil(t, master.Serial, "no serial is invented")
		})
	}
}

// The serial-less path keeps every rule the standalone path has: one root
// chassis row, an allow-listed vendor, and no operator-pinned model.
func TestTranslateAsStack_SerialLessChassisModelKeepsTheStandaloneRules(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(ObjectIDValueMap)
		pin  ModelPin
	}{
		"two chassis rows": {edit: func(o ObjectIDValueMap) {
			o[".1.3.6.1.2.1.47.1.1.1.1.4.2"] = Value{Value: "0"}
			o[".1.3.6.1.2.1.47.1.1.1.1.5.2"] = Value{Value: "3"}
			o[".1.3.6.1.2.1.47.1.1.1.1.13.2"] = Value{Value: "PN-48P-B"}
		}},
		"a row inside another entity": {edit: func(o ObjectIDValueMap) {
			o[".1.3.6.1.2.1.47.1.1.1.1.4.1"] = Value{Value: "7"}
		}},
		"a vendor outside the list": {edit: func(o ObjectIDValueMap) {
			o[oidSysObjectIDScalar] = Value{Value: ".1.3.6.1.4.1.99999.1.1"}
		}},
		"a model pinned by defaults": {pin: ModelPinnedByDefaults},
		"a model pinned by lookup":   {pin: ModelPinnedByLookup},
	} {
		t.Run(name, func(t *testing.T) {
			master, entities, oids := standaloneWithModel("PN-48P-A")
			oids[".1.3.6.1.2.1.47.1.1.1.1.11.1"] = Value{Value: ""}
			if tc.edit != nil {
				tc.edit(oids)
			}

			TranslateAsStack(entities, oids, nil, nil, "", tc.pin, slog.Default())

			assert.Equal(t, "vendorProductName48", *master.DeviceType.Model)
		})
	}
}

// A row surviving beside a serial-less one may be one member of a stack seen
// in part, so it does not name the device either.
func TestTranslateAsStack_SerialLessSecondRowKeepsLookup(t *testing.T) {
	for name, serial := range map[string]*string{"empty serial": strPtr(""), "serial absent": nil} {
		t.Run(name, func(t *testing.T) {
			master, entities, oids := standaloneWithModel("PN-48P-A")
			oids[".1.3.6.1.2.1.47.1.1.1.1.4.2"] = Value{Value: "0"}
			oids[".1.3.6.1.2.1.47.1.1.1.1.5.2"] = Value{Value: "3"}
			oids[".1.3.6.1.2.1.47.1.1.1.1.13.2"] = Value{Value: "PN-24P-B"}
			if serial != nil {
				oids[".1.3.6.1.2.1.47.1.1.1.1.11.2"] = Value{Value: *serial}
			}

			TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

			assert.Equal(t, "vendorProductName48", *master.DeviceType.Model)
			require.NotNil(t, master.Serial, "the surviving row still gives the serial")
			assert.Equal(t, "SN0001", *master.Serial)
		})
	}
}

// A lone row that survived only because rows sharing its neighbour's member id
// were refused is not the whole chassis: it keeps the serial but not the type.
func TestTranslateAsStack_StandaloneAfterRefusedRowsKeepsLookup(t *testing.T) {
	master, entities, oids := standaloneWithModel("PN-48P-A")
	oids[".1.3.6.1.2.1.47.1.1.1.1.6.1"] = Value{Value: "1"}
	for _, idx := range []string{"1000", "2000"} {
		oids[".1.3.6.1.2.1.47.1.1.1.1.4."+idx] = Value{Value: "0"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.5."+idx] = Value{Value: "3"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.6."+idx] = Value{Value: "2"}
		oids[".1.3.6.1.2.1.47.1.1.1.1.11."+idx] = Value{Value: "SN-" + idx}
		oids[".1.3.6.1.2.1.47.1.1.1.1.13."+idx] = Value{Value: "PN-OTHER"}
	}

	TranslateAsStack(entities, oids, nil, nil, "", ModelNotPinned, slog.Default())

	assert.Equal(t, "SN0001", *master.Serial)
	assert.Equal(t, "vendorProductName48", *master.DeviceType.Model)
}

// twoMemberStack extends standaloneWithModel with a second chassis row of
// another model.
func twoMemberStack() (*diode.Device, []diode.Entity, ObjectIDValueMap) {
	master, entities, oids := standaloneWithModel("PN-48P-A")
	oids[".1.3.6.1.2.1.47.1.1.1.1.6.1"] = Value{Value: "1"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.4.1000"] = Value{Value: "0"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.5.1000"] = Value{Value: "3"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.6.1000"] = Value{Value: "2"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.11.1000"] = Value{Value: "SN0002"}
	oids[".1.3.6.1.2.1.47.1.1.1.1.13.1000"] = Value{Value: "PN-24P-B"}
	return master, entities, oids
}

func deviceModels(entities []diode.Entity) []string {
	var models []string
	for _, e := range entities {
		if d, ok := e.(*diode.Device); ok {
			models = append(models, d.GetDeviceType().GetModel())
		}
	}
	return models
}

// A lookup entry names a standalone device only: stack members keep their own
// chassis models, as they always have.
func TestTranslateAsStack_StackPinnedByLookupKeepsMemberModels(t *testing.T) {
	_, entities, oids := twoMemberStack()

	out := TranslateAsStack(entities, oids, nil, nil, "", ModelPinnedByLookup, slog.Default())

	assert.Equal(t, []string{"PN-48P-A", "PN-24P-B"}, deviceModels(out))
}

// A model pinned in defaults is a hard override even where the mapper could
// build no device type for it: the chassis rows never name the stack instead.
func TestTranslateAsStack_StackPinnedWithoutDeviceTypeTakesNoChassisModel(t *testing.T) {
	master, entities, oids := twoMemberStack()
	master.DeviceType = nil

	out := TranslateAsStack(entities, oids, nil, nil, "", ModelPinnedByDefaults, slog.Default())

	assert.Equal(t, []string{"", ""}, deviceModels(out))
}

// A standalone device named by a lookup entry keeps it.
func TestTranslateAsStack_StandalonePinnedByLookupKeepsLookup(t *testing.T) {
	master, entities, oids := standaloneWithModel("PN-48P-A")

	TranslateAsStack(entities, oids, nil, nil, "", ModelPinnedByLookup, slog.Default())

	assert.Equal(t, "vendorProductName48", *master.DeviceType.Model)
}

// A pinned model wins on a stack too: the master and every member keep it.
func TestTranslateAsStack_StackPinnedModelWins(t *testing.T) {
	master, entities, oids := twoMemberStack()

	out := TranslateAsStack(entities, oids, nil, nil, "", ModelPinnedByDefaults, slog.Default())

	assert.Equal(t, []string{"vendorProductName48", "vendorProductName48"}, deviceModels(out))
	assert.Equal(t, "vendorProductName48", *master.DeviceType.Model)
}

// A stack numbered from 0 sends its master at position 0. NetBox puts a new
// chassis master at position 1, the position member 1 also claims, and that
// member is then refused by the (virtual_chassis, vc_position) uniqueness rule
// unless the plugin applies the position the master ref carries.
func TestTranslateAsStack_ZeroBasedStackMasterTakesItsOwnPosition(t *testing.T) {
	master := &diode.Device{Name: strPtr("vc-a"), Site: &diode.Site{Name: strPtr("lab")}}

	out := TranslateAsStack([]diode.Entity{master}, junosThreeFPCRows(), map[*diode.Interface]int{}, nil, "", ModelNotPinned, slog.Default())

	var vc *diode.VirtualChassis
	var positions []int64
	for _, e := range out {
		switch v := e.(type) {
		case *diode.VirtualChassis:
			vc = v
		case *diode.Device:
			if v == master {
				continue
			}
			require.NotNil(t, v.VcPosition)
			positions = append(positions, *v.VcPosition)
			require.NotNil(t, v.VirtualChassis)
			assert.Nil(t, v.VirtualChassis.Master.VcPosition,
				"a member's ref to its chassis master stays matcher-only")
		}
	}
	require.NotNil(t, vc)
	require.NotNil(t, vc.Master.VcPosition)
	assert.Equal(t, int64(0), *vc.Master.VcPosition)
	assert.ElementsMatch(t, []int64{1, 2}, positions)
	assert.Nil(t, master.VcPosition)
	assert.Nil(t, master.VirtualChassis)
}
