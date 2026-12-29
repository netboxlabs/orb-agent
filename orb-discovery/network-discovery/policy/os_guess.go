package policy

import (
	"github.com/Ullaakut/nmap/v3"

	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/config"
)

// osGuess returns nmap's most accurate OS match for a host, described by that
// match's most accurate class, or nil when nmap made no match. The first of
// equally accurate matches or classes wins, as nmap lists its best first.
func osGuess(os nmap.OS) *config.OSGuess {
	var best *nmap.OSMatch
	for i := range os.Matches {
		if best == nil || os.Matches[i].Accuracy > best.Accuracy {
			best = &os.Matches[i]
		}
	}
	if best == nil {
		return nil
	}
	guess := &config.OSGuess{Name: best.Name, Accuracy: best.Accuracy}

	var class *nmap.OSClass
	for i := range best.Classes {
		if class == nil || best.Classes[i].Accuracy > class.Accuracy {
			class = &best.Classes[i]
		}
	}
	if class != nil {
		guess.Vendor = class.Vendor
		guess.Family = class.Family
		guess.Generation = class.OSGeneration
		guess.Type = class.Type
		for _, cpe := range class.CPEs {
			guess.CPEs = append(guess.CPEs, string(cpe))
		}
	}
	return guess
}
