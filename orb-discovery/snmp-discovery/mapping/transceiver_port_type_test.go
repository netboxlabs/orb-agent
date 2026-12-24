package mapping

import (
	"fmt"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
)

func typedIface(name, typ string, module *diode.Module) *diode.Interface {
	return &diode.Interface{Name: strPtr(name), Type: strPtr(typ), Module: module}
}

// linkedOnce links each transceiver to one interface of its own, as module
// discovery's interface map would.
func linkedOnce(transceivers map[*diode.Module]string) ModuleTranslation {
	ifaces := map[string]*diode.Module{}
	i := 0
	for m := range transceivers {
		i++
		ifaces[fmt.Sprint(i)] = m
	}
	return ModuleTranslation{Transceivers: transceivers, IfaceModules: ifaces}
}

// rateTypesOf records each interface's current type as the type of its rate,
// as the interface mapper does.
func rateTypesOf(ifaces ...*diode.Interface) map[*diode.Interface]string {
	out := map[*diode.Interface]string{}
	for _, i := range ifaces {
		out[i] = i.GetType()
	}
	return out
}

func TestPluggableFormFactor(t *testing.T) {
	for pid, want := range map[string]string{
		"SFP-10G-LR":       formFactorSFP,
		"SFP-10G-T-X":      formFactorSFP,
		"SFP-H10GB-CU3M":   formFactorSFP,
		"SFP+-10G-SR":      formFactorSFP,
		"GLC-SX-MMD":       formFactorSFP,
		"glc-te":           formFactorSFP,
		"SFP-1.25G-SX":     formFactorSFP,
		"SFP-2.5G-T":       formFactorSFP,
		" SFP-10G-SR ":     formFactorSFP,
		"X2-10GB-SR":       formFactorX2,
		"XFP-10G-MM-SR":    formFactorXFP,
		"XFP10G-SYN-LR":    formFactorXFP,
		"XENPAK-10GB-SR":   formFactorXenpak,
		"SFP-25G-SR-S":     "",
		"SFP-10/25G-LR-S":  "",
		"SFP-H25G-CU1M":    "",
		"SFP-50G-SR":       "",
		"SFP28-25G-SR":     "",
		"SFP56-50G-SR":     "",
		"QSFP-40G-SR4":     "",
		"QSFP28-100G-LR4":  "",
		"QSFP-4X10G-AOC3M": "",
		"QDD-400G-CU1M":    "",
		"OSFP-400G-DR4":    "",
		"CFP-100G-LR4":     "",
		"CVR-QSFP-SFP10G":  "",
		"CVR-X2-SFP10G":    "",
		"CFP2-100G-LR4":    "",
		"QSFP+-40G-SR4":    "",
		"QSFP56-200G-SR4":  "",
		// A part number of no known family, or none: the cage is the SFP or
		// SFP+ of the port's rate.
		"SYN-LX-1G":                    formFactorSFP,
		"SYN-GE-T":                     formFactorSFP,
		" syn-lx-1g ":                  formFactorSFP,
		"SYN-1.25G-SX":                 formFactorSFP,
		"":                             formFactorSFP,
		"Unknown":                      formFactorSFP,
		".1.3.6.1.4.1.9.12.3.1.9.76.5": formFactorSFP,
		// A GBIC whose part number names no family: the agent cannot tell it
		// from an SFP.
		"WS-G5484": formFactorSFP,
		// One that names a larger cage, or 25G or 50G, anywhere.
		"QSFP40G-SR4":   "",
		"SYN-OSFP-400G": "",
		"SYN-QDD-400G":  "",
		"SYN-CFP4-100G": "",
		"SYN-25G-SR":    "",
		"SYN-10/25G-LR": "",
	} {
		assert.Equal(t, want, pluggableFormFactor(pid), pid)
	}
}

// Every optic prefix has a decided form factor. Without one, a prefix the
// list gains would stop naming the SFP family once it is recognised.
func TestPluggableFormFactor_EveryOpticPrefixIsDecided(t *testing.T) {
	decided := map[string]string{
		"SFP-": formFactorSFP, "SFP+": formFactorSFP, "GLC-": formFactorSFP,
		"X2-": formFactorX2, "XFP-": formFactorXFP, "XENPAK-": formFactorXenpak,
		"SFP28-": "", "SFP56-": "", "QSFP-": "", "QSFP+": "", "QSFP28": "", "QSFP56-": "",
		"QDD-": "", "OSFP-": "", "CFP-": "", "CFP2-": "", "CVR-": "",
	}
	for _, p := range opticPIDPrefixes {
		want, ok := decided[p]
		if !assert.True(t, ok, "%s: decide the form factor it names", p) {
			continue
		}
		assert.Equal(t, want, pluggableFormFactor(p+"SYN"), p)
	}
	assert.Len(t, decided, len(opticPIDPrefixes))
}

// A port holding a transceiver gets the cage of its rate, wherever the
// payload carries it: as an entity, or under an address assigned to it.
func TestTypeTransceiverPorts(t *testing.T) {
	sfpPlus := &diode.Module{Serial: strPtr("OPTIC-1")}
	sfpPlus2 := &diode.Module{Serial: strPtr("OPTIC-2")}
	sfp := &diode.Module{Serial: strPtr("OPTIC-3")}
	sfp2 := &diode.Module{Serial: strPtr("OPTIC-4")}
	lineModule := &diode.Module{Serial: strPtr("LINE-1")}

	top := typedIface("TenGigabitEthernet1/49", "10gbase-t", sfpPlus)
	routed := typedIface("TenGigabitEthernet1/50", "10gbase-t", sfpPlus2)
	withMAC := typedIface("GigabitEthernet1/1", "1000base-t", sfp)
	fast := typedIface("eth3", "100base-tx", sfp2)
	onLineModule := typedIface("GigabitEthernet1/2", "1000base-t", lineModule)
	noModule := typedIface("GigabitEthernet1/3", "1000base-t", nil)

	entities := []diode.Entity{
		top,
		&diode.IPAddress{Address: strPtr("192.0.2.1/31"), AssignedObject: routed},
		&diode.MACAddress{MacAddress: strPtr("00:00:5E:00:53:01"), AssignedObject: withMAC},
		// The same interface under its MAC too: still one interface.
		&diode.MACAddress{MacAddress: strPtr("00:00:5E:00:53:02"), AssignedObject: routed},
		fast,
		onLineModule,
		noModule,
	}
	transceivers := map[*diode.Module]string{
		sfpPlus: formFactorSFP, sfpPlus2: formFactorSFP, sfp: formFactorSFP, sfp2: formFactorSFP,
	}

	TypeTransceiverPorts(entities, linkedOnce(transceivers), rateTypesOf(top, routed, withMAC, fast, onLineModule, noModule))

	assert.Equal(t, "10gbase-x-sfpp", top.GetType())
	assert.Equal(t, "10gbase-x-sfpp", routed.GetType(), "a routed port, under its address")
	assert.Equal(t, "1000base-x-sfp", withMAC.GetType(), "a port under its MAC address")
	assert.Equal(t, "100base-x-sfp", fast.GetType())
	assert.Equal(t, "1000base-t", onLineModule.GetType(), "a line module is not a transceiver")
	assert.Equal(t, "1000base-t", noModule.GetType(), "no module")
}

// The cage is the transceiver's own form factor: X2, XFP and XENPAK name
// theirs, and an optic naming none, or one too large for the rate, changes
// nothing.
func TestTypeTransceiverPorts_FormFactor(t *testing.T) {
	for _, c := range []struct {
		form, from, want string
	}{
		{formFactorX2, "10gbase-t", "10gbase-x-x2"},
		{formFactorXFP, "10gbase-t", "10gbase-x-xfp"},
		{formFactorXenpak, "10gbase-t", "10gbase-x-xenpak"},
		{formFactorX2, "1000base-t", "1000base-t"},
		// A down TenGigabitEthernet port, typed by its built-in pattern.
		{formFactorX2, "10gbase-x-sfpp", "10gbase-x-x2"},
		{formFactorXFP, "10gbase-x-sfpp", "10gbase-x-xfp"},
		{formFactorXenpak, "10gbase-x-sfpp", "10gbase-x-xenpak"},
		{formFactorSFP, "10gbase-x-sfpp", "10gbase-x-sfpp"},
		{formFactorSFP, "2.5gbase-t", "2.5gbase-x-sfp"},
		{formFactorSFP, "5gbase-t", "5gbase-t"},
		{formFactorSFP, "25gbase-x-sfp28", "25gbase-x-sfp28"},
		{"", "10gbase-t", "10gbase-t"},
	} {
		optic := &diode.Module{Serial: strPtr("OPTIC-1")}
		port := typedIface("TenGigabitEthernet1/1", c.from, optic)
		TypeTransceiverPorts([]diode.Entity{port}, linkedOnce(map[*diode.Module]string{optic: c.form}), rateTypesOf(port))
		assert.Equal(t, c.want, port.GetType(), "%q from %s", c.form, c.from)
	}
}

// A transceiver linked to several interfaces, such as a breakout cable's
// lanes, says nothing about any one of them.
func TestTypeTransceiverPorts_SharedTransceiverChangesNothing(t *testing.T) {
	optic := &diode.Module{Serial: strPtr("OPTIC-1")}
	lane1 := typedIface("Ethernet49/1", "10gbase-t", optic)
	lane2 := typedIface("Ethernet49/2", "10gbase-t", optic)

	modules := ModuleTranslation{
		Transceivers: map[*diode.Module]string{optic: formFactorSFP},
		IfaceModules: map[string]*diode.Module{"49": optic, "50": optic},
	}

	TypeTransceiverPorts([]diode.Entity{lane1, lane2}, modules, rateTypesOf(lane1, lane2))

	assert.Equal(t, "10gbase-t", lane1.GetType())
	assert.Equal(t, "10gbase-t", lane2.GetType())
}

// The interfaces a transceiver is linked to are counted in module discovery's
// interface map, so one left out of the payload, such as by
// interface_exclude_patterns, still counts.
func TestTypeTransceiverPorts_SharedWithExcludedInterface(t *testing.T) {
	optic := &diode.Module{Serial: strPtr("OPTIC-1")}
	lane1 := typedIface("Ethernet49/1", "10gbase-t", optic)
	modules := ModuleTranslation{
		Transceivers: map[*diode.Module]string{optic: formFactorSFP},
		IfaceModules: map[string]*diode.Module{"49": optic, "50": optic},
	}

	TypeTransceiverPorts([]diode.Entity{lane1}, modules, rateTypesOf(lane1))

	assert.Equal(t, "10gbase-t", lane1.GetType())
}

// A type the resolver did not take from a rate is kept.
func TestTypeTransceiverPorts_OnlyRateTypes(t *testing.T) {
	optic := &diode.Module{Serial: strPtr("OPTIC-1")}
	userTyped := typedIface("25", "1000base-t", optic)

	TypeTransceiverPorts([]diode.Entity{userTyped}, linkedOnce(map[*diode.Module]string{optic: formFactorSFP}), nil)

	assert.Equal(t, "1000base-t", userTyped.GetType())
}

// A subinterface's parent reference is built from the parent's own type, and
// goes out with it, so it carries the cage too.
func TestTypeTransceiverPorts_ParentReferenceFollows(t *testing.T) {
	optic := &diode.Module{Serial: strPtr("OPTIC-1")}
	port := typedIface("TenGigabitEthernet1/49", "10gbase-t", optic)
	unit := &diode.Interface{
		Name: strPtr("TenGigabitEthernet1/49.10"),
		Type: strPtr("virtual"),
		// As ResolveSubinterfaceParents builds it.
		Parent: &diode.Interface{Name: port.Name, Type: port.Type, Device: port.Device},
	}

	TypeTransceiverPorts([]diode.Entity{port, unit}, linkedOnce(map[*diode.Module]string{optic: formFactorSFP}), rateTypesOf(port))

	assert.Equal(t, "10gbase-x-sfpp", port.GetType())
	assert.Equal(t, "10gbase-x-sfpp", unit.Parent.GetType())
}

// A type changed after the resolver recorded it is left alone.
func TestTypeTransceiverPorts_RetypedSinceKeepsItsType(t *testing.T) {
	optic := &diode.Module{Serial: strPtr("OPTIC-1")}
	unit := typedIface("xe-0/0/1.0", "virtual", optic)

	TypeTransceiverPorts([]diode.Entity{unit}, linkedOnce(map[*diode.Module]string{optic: formFactorSFP}),
		map[*diode.Interface]string{unit: "10gbase-t"})

	assert.Equal(t, "virtual", unit.GetType())
}
