package mapping

import (
	"regexp"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"
)

// The pluggable form factors a transceiver's part number can name, among
// those a port is typed by.
const (
	formFactorSFP    = "sfp"
	formFactorX2     = "x2"
	formFactorXFP    = "xfp"
	formFactorXenpak = "xenpak"
)

// cageTypes maps a form factor and the Ethernet type of a port's rate to the
// type of a cage of that form factor and rate. A rate missing here has no
// NetBox type for that form factor, or is typed as a cage already. A 10G port
// that reports no usable speed has the SFP+ type of its built-in pattern.
var cageTypes = map[string]map[string]string{
	formFactorSFP: {
		"100base-tx": "100base-x-sfp",
		"1000base-t": "1000base-x-sfp",
		"2.5gbase-t": "2.5gbase-x-sfp",
		"10gbase-t":  "10gbase-x-sfpp",
	},
	formFactorX2:     {"10gbase-t": "10gbase-x-x2", "10gbase-x-sfpp": "10gbase-x-x2"},
	formFactorXFP:    {"10gbase-t": "10gbase-x-xfp", "10gbase-x-sfpp": "10gbase-x-xfp"},
	formFactorXenpak: {"10gbase-t": "10gbase-x-xenpak", "10gbase-x-sfpp": "10gbase-x-xenpak"},
}

// sfpFasterRe matches an SFP part number that names 25G or 50G: an SFP28 or
// SFP56 optic, whose cage is not the SFP or SFP+ of a slower rate. A decimal
// rate such as the 1.25G of a gigabit SFP is not one.
var sfpFasterRe = regexp.MustCompile(`(^|[^0-9.])(25|50)G`)

// largerCageRe matches a part number that names a cage larger than an SFP
// anywhere in it, as one without a known prefix can.
var largerCageRe = regexp.MustCompile(`QSFP|OSFP|QDD|CFP`)

// pluggableFormFactor returns the form factor a transceiver's part number
// names, or "" when it names none a port is typed by. QSFP and larger optics,
// adapters (CVR-) and SFP28 or SFP56 optics name a cage that the rate of one
// of their interfaces does not. A dashless XFP (XFP10G...) is an XFP. Any
// other part number without a known prefix, or none, names the SFP family:
// the port holding it is a cage, and up to 10G that cage is most likely an
// SFP or SFP+. One that still names a larger cage, or 25G or 50G, names
// nothing.
func pluggableFormFactor(partNumber string) string {
	pid := strings.ToUpper(strings.TrimSpace(partNumber))
	switch {
	case strings.HasPrefix(pid, "SFP-"), strings.HasPrefix(pid, "SFP+"), strings.HasPrefix(pid, "GLC-"):
		if sfpFasterRe.MatchString(pid) {
			return ""
		}
		return formFactorSFP
	case strings.HasPrefix(pid, "X2-"):
		return formFactorX2
	case strings.HasPrefix(pid, "XFP"): // XFP- or the dashless XFP10G...
		return formFactorXFP
	case strings.HasPrefix(pid, "XENPAK-"):
		return formFactorXenpak
	}
	if hasOpticPIDPrefix(pid) || largerCageRe.MatchString(pid) || sfpFasterRe.MatchString(pid) {
		return ""
	}
	return formFactorSFP
}

// transceiverFormFactor returns the form factor model, the part number m is
// emitted with, names, or "" when m sits inside another transceiver, as an
// optic in an adapter does: its cage is the adapter's.
func transceiverFormFactor(inv ModuleInventory, transceivers map[string]struct{}, m ModuleEntry, model string) string {
	ent := m.EntIndex
	for hop := 0; hop < 32; hop++ {
		parent, has := inv.ContainedIn[ent]
		if !has || parent == "" || parent == "0" || parent == ent {
			break
		}
		if _, ok := transceivers[parent]; ok {
			return ""
		}
		ent = parent
	}
	return pluggableFormFactor(model)
}

// TypeTransceiverPorts types each interface holding a transceiver as the cage
// of the transceiver's form factor, at the rate rateTypes records for it. A
// transceiver in a port is the device saying the port is a cage, which
// neither its name nor its speed can tell: a TenGigabitEthernet port is as
// likely 10GBASE-T copper. Runs after AttachIfaceModules, over the same
// referrer shapes.
//
// modules.Transceivers maps each emitted transceiver to its form factor; see
// pluggableFormFactor. An interface keeps its type when:
//   - it is missing from rateTypes (see resolveInterfaceType), or a later
//     step changed its type, such as a disputed unit typed virtual again;
//   - its transceiver names no form factor, or none with a type at its rate;
//   - its transceiver is linked to other interfaces too, such as the lanes of
//     a breakout cable, so it says nothing about any one of them. The links
//     are counted in modules.IfaceModules, so an interface left out of the
//     payload, such as by interface_exclude_patterns, still counts.
//
// The type is changed in place: the parent reference of a subinterface was
// built with this interface's type pointer, and must not go out with the
// copper type the interface no longer has.
func TypeTransceiverPorts(
	entities []diode.Entity,
	modules ModuleTranslation,
	rateTypes map[*diode.Interface]string,
) {
	if len(modules.Transceivers) == 0 || len(rateTypes) == 0 {
		return
	}
	links := map[*diode.Module]int{}
	for _, m := range modules.IfaceModules {
		links[m]++
	}
	forEachInterface(entities, func(iface *diode.Interface) {
		if iface == nil || iface.Module == nil || links[iface.Module] != 1 {
			return
		}
		form, ok := modules.Transceivers[iface.Module]
		if !ok {
			return
		}
		rateType, ok := rateTypes[iface]
		if !ok || iface.Type == nil || *iface.Type != rateType {
			return
		}
		if cage := cageTypes[form][rateType]; cage != "" {
			*iface.Type = cage
		}
	})
}
