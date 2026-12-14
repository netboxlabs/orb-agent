package config

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// VrfParameters mirrors device-discovery's VrfParameters: a polymorphic
// config primitive that accepts either a scalar string (interpreted as
// VRF Name) or a map of {name, rd, tenant, description, comments, tags}.
// This lets operators attach a Route Distinguisher (and richer metadata)
// to the discovered IP addresses' VRF so NetBox can match an existing
// (name, rd) tuple instead of being forced into the legacy rd=name
// fallback. Tenant is the VRF's own tenant, never taken from another
// tenant default: Diode matches a VRF without an rd by name and tenant,
// so a VRF owned by a tenant in NetBox is created again unless named.
type VrfParameters struct {
	Name        string           `yaml:"name"`
	Rd          string           `yaml:"rd,omitempty"`
	Tenant      TenantParameters `yaml:"tenant,omitempty"`
	Description string           `yaml:"description,omitempty"`
	Comments    string           `yaml:"comments,omitempty"`
	Tags        []string         `yaml:"tags,omitempty"`
}

// The keys a vrf mapping, and the tenant inside it, accept.
var (
	vrfKeys    = yamlFieldNames(reflect.TypeFor[VrfParameters]())
	tenantKeys = yamlFieldNames(reflect.TypeFor[TenantParameters]())
)

// UnmarshalYAML accepts both shapes:
//   - scalar:  vrf: production
//   - mapping: vrf: {name: production, rd: "65000:100"}
//
// The scalar form populates only Name (Rd left empty), which differs
// from the pre-fix behaviour where the agent silently set Rd=Name.
//
// Explicit YAML null (vrf: null, vrf: ~) decodes to the zero value
// instead of the literal string "null" — this is decode safety to
// avoid creating a phantom VRF named "null". It does NOT, by itself,
// clear an inherited VRF default at override merge time: MergeDefaults
// treats the zero value the same way as an absent override key
// (non-empty-wins, matching every other override_defaults field).
//
// An unknown key in the mapping or in its tenant is refused: a misspelt
// rd, tenant or group would match a different VRF, which then stays in
// NetBox.
func (v *VrfParameters) UnmarshalYAML(node *yaml.Node) error {
	// Reset up front so a stale receiver (re-decoded into the same
	// struct) doesn't keep Rd / Description / Comments / Tags from a
	// previous pass when the new YAML only sets Name via the scalar
	// form.
	*v = VrfParameters{}
	switch node.Kind {
	case yaml.ScalarNode:
		// YAML null tag: leave the struct as the zero value.
		if node.Tag == "!!null" {
			return nil
		}
		v.Name = node.Value
		return nil
	case yaml.MappingNode:
		fields, err := mappingFields(node, "vrf", vrfKeys)
		if err != nil {
			return err
		}
		if tenant, ok := fields["tenant"]; ok {
			for tenant.Kind == yaml.AliasNode {
				tenant = *tenant.Alias
			}
			if tenant.Kind == yaml.MappingNode {
				if _, err := mappingFields(&tenant, "vrf.tenant", tenantKeys); err != nil {
					return err
				}
			}
		}
		type alias VrfParameters
		var a alias
		if err := node.Decode(&a); err != nil {
			return err
		}
		*v = VrfParameters(a)
		return nil
	default:
		return fmt.Errorf("vrf: expected string or mapping, got node kind %d", node.Kind)
	}
}

// mappingFields decodes a mapping once merge keys and aliases resolve, and
// refuses a key outside known.
func mappingFields(node *yaml.Node, path string, known map[string]bool) (map[string]yaml.Node, error) {
	var fields map[string]yaml.Node
	if err := node.Decode(&fields); err != nil {
		return nil, err
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if !known[key] {
			return nil, fmt.Errorf("%s has no %q key", path, key)
		}
	}
	return fields, nil
}

// TenantParameters names a tenant: the device's, an address's, a prefix's,
// a VLAN's or a VRF's. Accepts either a plain string (tenant name) or a
// mapping, mirroring device-discovery. At override time it is refined or
// replaced by refineTenant.
type TenantParameters struct {
	Name        string   `yaml:"name"`
	Group       string   `yaml:"group,omitempty"`
	Description string   `yaml:"description,omitempty"`
	Comments    string   `yaml:"comments,omitempty"`
	Tags        []string `yaml:"tags,omitempty"`
}

// UnmarshalYAML accepts a scalar tenant name or a mapping.
func (t *TenantParameters) UnmarshalYAML(node *yaml.Node) error {
	// Reset up front so a stale receiver doesn't keep fields from a
	// previous mapping-form pass when the new YAML is scalar.
	*t = TenantParameters{}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return nil
		}
		t.Name = node.Value
		return nil
	case yaml.MappingNode:
		type alias TenantParameters
		var a alias
		if err := node.Decode(&a); err != nil {
			return err
		}
		*t = TenantParameters(a)
		return nil
	default:
		return fmt.Errorf("tenant: expected string or mapping, got node kind %d", node.Kind)
	}
}

// otherTenant reports whether b names another tenant than a: another name
// where both give one, or a group other than a's, including one a lacks, since
// NetBox can hold an ungrouped tenant and a grouped one of the same name.
// Values compare trimmed, as Diode compares them.
func otherTenant(a, b TenantParameters) bool {
	group := trim(b.Group)
	return otherName(a.Name, b.Name) || group != "" && group != trim(a.Group)
}

// otherName reports whether two names are both given, once trimmed, and
// differ: a blank name names nothing.
func otherName(a, b string) bool {
	a, b = trim(a), trim(b)
	return a != "" && b != "" && a != b
}

// otherVrf reports whether b names another VRF than a. Diode finds a VRF with
// an rd by the rd alone and one without by its name and tenant, matching by
// name only when the payload has no rd: another name, an rd other than a's
// (including one a lacks), another tenant where both give one, or, with no rd
// on either side, a tenant a lacks. A tenant added to a VRF with an rd refines
// it, since the rd still identifies it, and a VRF with neither name nor rd is
// a template every override refines.
func otherVrf(a, b VrfParameters) bool {
	rdA, rdB := trim(a.Rd), trim(b.Rd)
	if trim(a.Name) == "" && rdA == "" {
		return false
	}
	if otherName(a.Name, b.Name) || rdB != "" && rdB != rdA {
		return true
	}
	tenantA := trim(a.Tenant.Name)
	if tenantA != "" && !b.Tenant.isZero() {
		return otherTenant(a.Tenant, b.Tenant)
	}
	return rdA == "" && rdB == "" && trim(b.Tenant.Name) != "" && tenantA == ""
}

// refineTenant overlays non-zero override fields onto dst in place, or
// replaces dst whole, keeping its name when the override gives none, when the
// override names another tenant: that tenant must not take this one's group
// or description, which would put it, or match it, in the wrong group.
func refineTenant(dst, override *TenantParameters) {
	if otherTenant(*dst, *override) {
		name := dst.Name
		*dst = *override
		if trim(dst.Name) == "" {
			dst.Name = name
		}
		return
	}
	if trim(override.Name) != "" {
		dst.Name = override.Name
	}
	if override.Group != "" {
		dst.Group = override.Group
	}
	if override.Description != "" {
		dst.Description = override.Description
	}
	if override.Comments != "" {
		dst.Comments = override.Comments
	}
	if len(override.Tags) > 0 {
		dst.Tags = override.Tags
	}
}

// Status represents the status of the snmp-discovery service
type Status struct {
	StartTime     time.Time `json:"start_time"`
	UpTimeSeconds int64     `json:"up_time_seconds"`
	Version       string    `json:"version"`
}

// Scope represents the scope of a policy
type Scope struct {
	Targets        []Target       `yaml:"targets"`
	Authentication Authentication `yaml:"authentication"`
}

// Target represents a target host to crawl
type Target struct {
	Host             string          `yaml:"host"`
	Port             uint16          `yaml:"port" default:"161"`
	Authentication   *Authentication `yaml:"authentication,omitempty"`
	OverrideDefaults *Defaults       `yaml:"override_defaults,omitempty"`
	NetboxID         *int            `yaml:"netbox_id,omitempty"`
}

// Authentication represents the authentication credentials for a target host
type Authentication struct {
	ProtocolVersion string `yaml:"protocol_version"`
	Community       string `yaml:"community"`
	SecurityLevel   string `yaml:"security_level"`
	Username        string `yaml:"username"`
	AuthProtocol    string `yaml:"auth_protocol"`
	AuthPassphrase  string `yaml:"auth_passphrase"`
	PrivProtocol    string `yaml:"priv_protocol"`
	PrivPassphrase  string `yaml:"priv_passphrase"`
	// ContextName is the SNMPv3 context name (snmpwalk -n). Devices that expose
	// their MIB data in a named context return nothing for the default context,
	// so an absent value looks like a successful empty walk. Rejected for
	// v1/v2c, which have no context concept.
	ContextName string `yaml:"context_name,omitempty"`
}

// IPAddressDefaults represents default values for a specific entity type
type IPAddressDefaults struct {
	Description string           `yaml:"description,omitempty"`
	Tags        []string         `yaml:"tags,omitempty"`
	Comments    string           `yaml:"comments,omitempty"`
	Role        string           `yaml:"role,omitempty"`
	Tenant      TenantParameters `yaml:"tenant,omitempty"`
	Vrf         VrfParameters    `yaml:"vrf,omitempty"`
	// Per-address-family overrides mirroring device-discovery: when set,
	// the family-specific VRF wins for that AF's IP addresses; otherwise
	// the AF-agnostic Vrf above applies.
	VrfIpv4 VrfParameters `yaml:"vrf_ipv4,omitempty"`
	VrfIpv6 VrfParameters `yaml:"vrf_ipv6,omitempty"`
}

// IsZero reports whether no VrfParameters field is set.
func (v VrfParameters) IsZero() bool {
	return v.Name == "" && v.Rd == "" && v.Tenant.isZero() && v.Description == "" &&
		v.Comments == "" && len(v.Tags) == 0
}

// isZero reports whether no TenantParameters field is set.
func (t TenantParameters) isZero() bool {
	return t.Name == "" && !t.rich()
}

// rich reports whether the tenant is written as more than a bare name.
func (t TenantParameters) rich() bool {
	return t.Group != "" || t.Description != "" || t.Comments != "" || len(t.Tags) > 0
}

// resolveVrfForFamily implements the shared per-AF selection rule: the
// family-specific override wins when any of its fields is set; otherwise
// the AF-agnostic vrf applies. The second return names the knob that
// resolved ("vrf", "vrf_ipv4", "vrf_ipv6") for diagnostics.
func resolveVrfForFamily(vrf, v4, v6 VrfParameters, family string) (VrfParameters, string) {
	var af VrfParameters
	switch family {
	case "ipv4":
		af = v4
	case "ipv6":
		af = v6
	}
	if !af.IsZero() {
		return af, "vrf_" + family
	}
	return vrf, "vrf"
}

// VrfForFamily resolves the effective VRF defaults for an address family
// ("ipv4" or "ipv6"). See resolveVrfForFamily.
func (d *IPAddressDefaults) VrfForFamily(family string) (VrfParameters, string) {
	return resolveVrfForFamily(d.Vrf, d.VrfIpv4, d.VrfIpv6, family)
}

// PrefixDefaults represents default values applied to derived Prefix
// entities. Mirrors device-discovery's defaults.prefix block.
type PrefixDefaults struct {
	Description string           `yaml:"description,omitempty"`
	Tags        []string         `yaml:"tags,omitempty"`
	Comments    string           `yaml:"comments,omitempty"`
	Role        string           `yaml:"role,omitempty"`
	Tenant      TenantParameters `yaml:"tenant,omitempty"`
	Vrf         VrfParameters    `yaml:"vrf,omitempty"`
	VrfIpv4     VrfParameters    `yaml:"vrf_ipv4,omitempty"`
	VrfIpv6     VrfParameters    `yaml:"vrf_ipv6,omitempty"`
	// Explicit prefix scope. Setting either puts the operator in
	// "explicit mode" and the propagate_defaults_to_prefix_scope cascade
	// is skipped wholesale.
	ScopeSite     string `yaml:"scope_site,omitempty"`
	ScopeLocation string `yaml:"scope_location,omitempty"`
}

// VrfForFamily resolves the effective prefix VRF defaults for an address
// family. See resolveVrfForFamily.
func (d *PrefixDefaults) VrfForFamily(family string) (VrfParameters, string) {
	return resolveVrfForFamily(d.Vrf, d.VrfIpv4, d.VrfIpv6, family)
}

// InterfaceDefaults represents default values for a specific entity type
type InterfaceDefaults struct {
	Description string   `yaml:"description,omitempty"`
	Tags        []string `yaml:"tags,omitempty"`
	Type        string   `yaml:"if_type,omitempty"`
}

// InterfacePattern represents a regex pattern for interface type matching
type InterfacePattern struct {
	Match string `yaml:"match"` // Regex pattern for interface name
	Type  string `yaml:"type"`  // NetBox interface type to assign
}

// DeviceDefaults represents default values for a specific entity type
type DeviceDefaults struct {
	Description  string   `yaml:"description,omitempty"`
	Tags         []string `yaml:"tags,omitempty"`
	Comments     string   `yaml:"comments,omitempty"`
	Model        string   `yaml:"model,omitempty"`
	Manufacturer string   `yaml:"manufacturer,omitempty"`
	Platform     string   `yaml:"platform,omitempty"`
}

// VLANGroupParameters names the VLAN group discovered VLANs are attached
// to and the NetBox object the group is scoped to. A bare string is the
// group name; the mapping form adds at most one scope_* field. With no
// scope the group is scoped to defaults.site, as the string form is.
type VLANGroupParameters struct {
	Name           string `yaml:"name,omitempty"`
	ScopeSite      string `yaml:"scope_site,omitempty"`
	ScopeSiteGroup string `yaml:"scope_site_group,omitempty"`
	ScopeRegion    string `yaml:"scope_region,omitempty"`
	ScopeLocation  string `yaml:"scope_location,omitempty"`
}

// UnmarshalYAML accepts a scalar group name or a mapping.
//
// An unknown key in the mapping is an error rather than the warning the
// rest of the policy gets: the warning pass cannot see inside a custom
// decoder, and a misspelled scope would otherwise fall back to a
// site-scoped group that then persists in NetBox.
func (g *VLANGroupParameters) UnmarshalYAML(node *yaml.Node) error {
	*g = VLANGroupParameters{}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return nil
		}
		g.Name = node.Value
		return nil
	case yaml.MappingNode:
		known := yamlFieldNames(reflect.TypeFor[VLANGroupParameters]())
		for i := 0; i+1 < len(node.Content); i += 2 {
			if key := node.Content[i].Value; !known[key] {
				return fmt.Errorf("vlan.group: unknown key %s", key)
			}
		}
		type alias VLANGroupParameters
		var a alias
		if err := node.Decode(&a); err != nil {
			return err
		}
		if a.Name == "" {
			return errors.New("vlan.group: name is required")
		}
		scopes := 0
		for _, v := range []string{a.ScopeSite, a.ScopeSiteGroup, a.ScopeRegion, a.ScopeLocation} {
			if v != "" {
				scopes++
			}
		}
		if scopes > 1 {
			return errors.New("vlan.group: only one scope may be set (scope_site, scope_site_group, scope_region, scope_location)")
		}
		*g = VLANGroupParameters(a)
		return nil
	default:
		return fmt.Errorf("vlan.group: expected string or mapping, got node kind %d", node.Kind)
	}
}

// VLANDefaults represents default values applied to discovered VLAN entities.
type VLANDefaults struct {
	Description string              `yaml:"description,omitempty"`
	Tags        []string            `yaml:"tags,omitempty"`
	Group       VLANGroupParameters `yaml:"group,omitempty"`
	Tenant      TenantParameters    `yaml:"tenant,omitempty"`
	Status      string              `yaml:"status,omitempty"`
	// Names sets the name sent for a VLAN ID, whatever the device reports.
	Names VLANNames `yaml:"names,omitempty"`
}

// Defaults represents the supported default values for a policy
type Defaults struct {
	Tags                     []string           `yaml:"tags,omitempty"`
	Site                     string             `yaml:"site,omitempty"`
	Location                 string             `yaml:"location,omitempty"`
	Role                     string             `yaml:"role,omitempty"`
	AssetTag                 string             `yaml:"asset_tag,omitempty"`
	Tenant                   TenantParameters   `yaml:"tenant,omitempty"`
	IPAddress                IPAddressDefaults  `yaml:"ip_address,omitempty"`
	Prefix                   PrefixDefaults     `yaml:"prefix,omitempty"`
	Interface                InterfaceDefaults  `yaml:"interface,omitempty"`
	Device                   DeviceDefaults     `yaml:"device,omitempty"`
	VLAN                     VLANDefaults       `yaml:"vlan,omitempty"`
	InterfacePatterns        []InterfacePattern `yaml:"interface_patterns,omitempty"`
	InterfaceExcludePatterns []string           `yaml:"interface_exclude_patterns,omitempty"`
	// VlanInterfaceNamePrefix names the VLAN interfaces a switch reports by
	// the bare VLAN ID, as prefix + VID. Empty keeps the device's name.
	VlanInterfaceNamePrefix string `yaml:"vlan_interface_name_prefix,omitempty"`
	// StackMemberNameTemplate names non-master virtual-chassis members.
	// Empty means DefaultStackMemberTemplate; see stack_naming.go.
	StackMemberNameTemplate string `yaml:"stack_member_name_template,omitempty"`
	// Rack is a literal NetBox rack name. Position (a U, possibly a
	// half U) and Face are accepted only in a target's override_defaults;
	// policy validation enforces that and NetBox's rules for them.
	Rack     RackText `yaml:"rack,omitempty"`
	Position *float64 `yaml:"position,omitempty"`
	Face     string   `yaml:"face,omitempty"`
}

// RackText is a rack name that must be YAML text. The agent re-marshals a
// policy before posting it, so an unquoted 01 arrives as the number 1 and 010
// as 8: a number is refused rather than taken as another rack's name.
type RackText string

// UnmarshalYAML refuses a rack name that is not YAML text. A null never
// reaches it: yaml leaves the field empty.
func (r *RackText) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!str" {
		return fmt.Errorf(`line %d: rack %s must be text; quote a numeric rack name, e.g. rack: "01"`,
			node.Line, node.Value)
	}
	*r = RackText(node.Value)
	return nil
}

// Rack faces accepted in override_defaults.face.
const (
	RackFaceFront = "front"
	RackFaceRear  = "rear"
)

// RackName returns the rack name without surrounding whitespace; empty
// means unset.
func (d *Defaults) RackName() string {
	return strings.TrimSpace(string(d.Rack))
}

// RackFace returns the face trimmed and lowercased; empty means unset.
func (d *Defaults) RackFace() string {
	return strings.ToLower(strings.TrimSpace(d.Face))
}

// mergeVrfParameters overlays non-zero override fields onto dst in place.
func mergeVrfParameters(dst, override *VrfParameters) {
	// An override naming another VRF (see otherVrf) takes nothing from the
	// policy's but its name when it gives none: inheriting the rest would
	// match, and rewrite, the policy's VRF. Its tenant is refined from the
	// policy's.
	if otherVrf(*dst, *override) {
		tenant := dst.Tenant
		refineTenant(&tenant, &override.Tenant)
		name := dst.Name
		*dst = *override
		if trim(dst.Name) == "" {
			dst.Name = name
		}
		if !override.Tenant.isZero() {
			dst.Tenant = tenant
		}
		return
	}
	if trim(override.Name) != "" {
		dst.Name = override.Name
	}
	if override.Rd != "" {
		dst.Rd = override.Rd
	}
	refineTenant(&dst.Tenant, &override.Tenant)
	if override.Description != "" {
		dst.Description = override.Description
	}
	if override.Comments != "" {
		dst.Comments = override.Comments
	}
	if len(override.Tags) > 0 {
		dst.Tags = override.Tags
	}
}

// MergeDefaults merges target-level override defaults with policy-level defaults
// Target overrides take precedence over policy defaults for non-zero values
func MergeDefaults(policyDefaults, overrideDefaults *Defaults) *Defaults {
	if overrideDefaults == nil {
		return policyDefaults
	}

	// Create a copy of policy defaults
	merged := *policyDefaults

	// Override top-level fields if set in override
	if overrideDefaults.Site != "" {
		merged.Site = overrideDefaults.Site
	}
	if overrideDefaults.Location != "" {
		merged.Location = overrideDefaults.Location
	}
	if overrideDefaults.Role != "" {
		merged.Role = overrideDefaults.Role
	}
	if overrideDefaults.AssetTag != "" {
		merged.AssetTag = overrideDefaults.AssetTag
	}
	if overrideDefaults.StackMemberNameTemplate != "" {
		merged.StackMemberNameTemplate = overrideDefaults.StackMemberNameTemplate
	}
	if overrideDefaults.VlanInterfaceNamePrefix != "" {
		merged.VlanInterfaceNamePrefix = overrideDefaults.VlanInterfaceNamePrefix
	}
	if overrideDefaults.RackName() != "" {
		merged.Rack = overrideDefaults.Rack
	}
	// Policy defaults never carry a position or face (validation rejects
	// them there), so these come only from the override.
	if overrideDefaults.Position != nil {
		position := *overrideDefaults.Position
		merged.Position = &position
	}
	if overrideDefaults.Face != "" {
		merged.Face = overrideDefaults.Face
	}
	refineTenant(&merged.Tenant, &overrideDefaults.Tenant)
	if len(overrideDefaults.Tags) > 0 {
		merged.Tags = overrideDefaults.Tags
	}

	// Merge IPAddress defaults
	if overrideDefaults.IPAddress.Description != "" {
		merged.IPAddress.Description = overrideDefaults.IPAddress.Description
	}
	if len(overrideDefaults.IPAddress.Tags) > 0 {
		merged.IPAddress.Tags = overrideDefaults.IPAddress.Tags
	}
	if overrideDefaults.IPAddress.Comments != "" {
		merged.IPAddress.Comments = overrideDefaults.IPAddress.Comments
	}
	if overrideDefaults.IPAddress.Role != "" {
		merged.IPAddress.Role = overrideDefaults.IPAddress.Role
	}
	refineTenant(&merged.IPAddress.Tenant, &overrideDefaults.IPAddress.Tenant)
	// Merge VRF defaults field-by-field so a per-target override can refine
	// a single VrfParameters knob (e.g. rd) without having to restate every
	// other field already set at the policy level. Matches the
	// Device/VLAN/Interface non-zero-value-wins pattern. The per-AF
	// overrides merge the same way, each against its own policy-level
	// counterpart only — an override vrf_ipv4 never bleeds into vrf.
	mergeVrfParameters(&merged.IPAddress.Vrf, &overrideDefaults.IPAddress.Vrf)
	mergeVrfParameters(&merged.IPAddress.VrfIpv4, &overrideDefaults.IPAddress.VrfIpv4)
	mergeVrfParameters(&merged.IPAddress.VrfIpv6, &overrideDefaults.IPAddress.VrfIpv6)

	// Merge Prefix defaults
	if overrideDefaults.Prefix.Description != "" {
		merged.Prefix.Description = overrideDefaults.Prefix.Description
	}
	if len(overrideDefaults.Prefix.Tags) > 0 {
		merged.Prefix.Tags = overrideDefaults.Prefix.Tags
	}
	if overrideDefaults.Prefix.Comments != "" {
		merged.Prefix.Comments = overrideDefaults.Prefix.Comments
	}
	if overrideDefaults.Prefix.Role != "" {
		merged.Prefix.Role = overrideDefaults.Prefix.Role
	}
	refineTenant(&merged.Prefix.Tenant, &overrideDefaults.Prefix.Tenant)
	if overrideDefaults.Prefix.ScopeSite != "" {
		merged.Prefix.ScopeSite = overrideDefaults.Prefix.ScopeSite
	}
	if overrideDefaults.Prefix.ScopeLocation != "" {
		merged.Prefix.ScopeLocation = overrideDefaults.Prefix.ScopeLocation
	}
	mergeVrfParameters(&merged.Prefix.Vrf, &overrideDefaults.Prefix.Vrf)
	mergeVrfParameters(&merged.Prefix.VrfIpv4, &overrideDefaults.Prefix.VrfIpv4)
	mergeVrfParameters(&merged.Prefix.VrfIpv6, &overrideDefaults.Prefix.VrfIpv6)

	// Merge Interface defaults
	if overrideDefaults.Interface.Description != "" {
		merged.Interface.Description = overrideDefaults.Interface.Description
	}
	if len(overrideDefaults.Interface.Tags) > 0 {
		merged.Interface.Tags = overrideDefaults.Interface.Tags
	}
	if overrideDefaults.Interface.Type != "" {
		merged.Interface.Type = overrideDefaults.Interface.Type
	}

	// Merge Device defaults
	if overrideDefaults.Device.Description != "" {
		merged.Device.Description = overrideDefaults.Device.Description
	}
	if len(overrideDefaults.Device.Tags) > 0 {
		merged.Device.Tags = overrideDefaults.Device.Tags
	}
	if overrideDefaults.Device.Comments != "" {
		merged.Device.Comments = overrideDefaults.Device.Comments
	}
	if overrideDefaults.Device.Model != "" {
		merged.Device.Model = overrideDefaults.Device.Model
	}
	if overrideDefaults.Device.Manufacturer != "" {
		merged.Device.Manufacturer = overrideDefaults.Device.Manufacturer
	}
	if overrideDefaults.Device.Platform != "" {
		merged.Device.Platform = overrideDefaults.Device.Platform
	}

	// Merge VLAN defaults
	if overrideDefaults.VLAN.Description != "" {
		merged.VLAN.Description = overrideDefaults.VLAN.Description
	}
	if len(overrideDefaults.VLAN.Tags) > 0 {
		merged.VLAN.Tags = overrideDefaults.VLAN.Tags
	}
	if overrideDefaults.VLAN.Group.Name != "" {
		merged.VLAN.Group = overrideDefaults.VLAN.Group
	}
	refineTenant(&merged.VLAN.Tenant, &overrideDefaults.VLAN.Tenant)
	if overrideDefaults.VLAN.Status != "" {
		merged.VLAN.Status = overrideDefaults.VLAN.Status
	}
	if len(overrideDefaults.VLAN.Names) > 0 {
		merged.VLAN.Names = overrideDefaults.VLAN.Names
	}

	// Override InterfacePatterns if provided
	if len(overrideDefaults.InterfacePatterns) > 0 {
		merged.InterfacePatterns = overrideDefaults.InterfacePatterns
	}

	// Override InterfaceExcludePatterns if provided
	if len(overrideDefaults.InterfaceExcludePatterns) > 0 {
		merged.InterfaceExcludePatterns = overrideDefaults.InterfaceExcludePatterns
	}

	return &merged
}

// UndefinedPlaceholder is the stand-in applyDefaults writes into site and role
// when the policy sets neither. It is a real NetBox object name, so an entity
// carrying it is scoped in form only.
const UndefinedPlaceholder = "undefined"

// DiscoverModules* are the accepted values for options.discover_modules.
// Off is the default when the field is unset.
const (
	DiscoverModulesOff       = "off"
	DiscoverModulesLinecards = "linecards"
	DiscoverModulesFull      = "full"
)

// InterfaceNameSource* are the accepted values for
// options.interface_name_source. Auto (the default) keeps the legacy
// ifDescr-preferred heuristic, and names interfaces that would share one
// name by ifName.
const (
	InterfaceNameSourceAuto    = "auto"
	InterfaceNameSourceIfName  = "ifname"
	InterfaceNameSourceIfDescr = "ifdescr"
)

// Options represents per-policy global behavior toggles peer to Defaults.
type Options struct {
	CreateUnknownVlans *bool `yaml:"create_unknown_vlans,omitempty"`

	// Tri-state pointer so we can distinguish unset (default = "off") from
	// explicit "off". Values:
	//   nil         → treat as "off" (default; zero behaviour change)
	//   "off"       → no module / module bay entities emitted
	//   "linecards" → top-level chassis-slot modules (linecards + supervisors;
	//                 PSU/fan classified for labelling but NOT emitted);
	//                 transceiver sub-bays dropped
	//   "full"      → linecards plus per-transceiver sub-bays; populates
	//                 Interface.Module on physical ports
	DiscoverModules *string `yaml:"discover_modules,omitempty"`

	// Tri-state pointer so unset (default = off) is distinguishable from
	// an explicit false. When true, the VRF MIB tables (MPLS-L3VPN-STD-MIB,
	// the legacy MPLS-VPN-MIB, CISCO-VRF-MIB) are walked and discovered
	// VRFs are emitted and attached to the IP addresses of their member
	// interfaces, taking precedence over the vrf / vrf_ipv4 / vrf_ipv6
	// defaults for those interfaces.
	DiscoverVrfs *bool `yaml:"discover_vrfs,omitempty"`

	// Tri-state pointer so unset (default = off) is distinguishable
	// from an explicit false. When true, the ENTITY-MIB
	// entPhysicalAssetID column is walked with the chassis inventory
	// and discovered values populate Device.asset_tag — the standalone
	// chassis row's tag goes on the target device; each virtual-chassis
	// member gets its own per-row tag. defaults.asset_tag, when
	// set, takes precedence on the target device. asset_tag is the
	// Diode plugin's highest-precedence device matcher, so duplicate
	// tags within one target are suppressed rather than emitted.
	DiscoverAssetTags *bool `yaml:"discover_asset_tags,omitempty"`

	// DiscoverCables reads LLDP neighbors and sends one cable per link
	// between two devices of the same policy. Unset or false: no neighbor
	// requests are made.
	DiscoverCables *bool `yaml:"discover_cables,omitempty"`

	// CablesRequireBothEnds sends a cable only when both devices report
	// the link. Unset or false: one report is enough.
	CablesRequireBothEnds *bool `yaml:"cables_require_both_ends,omitempty"`

	// Tri-state pointer; unset defaults to TRUE — Prefix entities are
	// derived from every discovered IP address (network of address/len),
	// matching device-discovery's behavior. Set false to opt out.
	EmitPrefixes *bool `yaml:"emit_prefixes,omitempty"`

	// Tri-state pointer; unset defaults to TRUE. Set false to send no
	// IPAddress entities, e.g. when addressing is planned in NetBox. The
	// run then sets no primary IP; prefixes are still derived from the
	// walked addresses unless emit_prefixes is false.
	EmitIPAddresses *bool `yaml:"emit_ip_addresses,omitempty"`

	// Tri-state pointer; unset defaults to FALSE — no Prefix is derived
	// from an IPv4 /32 or IPv6 /128 address, because a host prefix only
	// restates the address that is already emitted as an IPAddress (unless
	// emit_ip_addresses is false). Set
	// true to derive them anyway, e.g. when loopback /32s are tracked as
	// prefixes in NetBox. Note the default is the opposite of
	// emit_prefixes. IPv6 link-local prefixes are never derived and this
	// option does not affect them.
	EmitHostPrefixes *bool `yaml:"emit_host_prefixes,omitempty"`

	// Tri-state pointer; unset defaults to FALSE: an IPv6 link-local
	// address (fe80::/10) is not sent, because it is only unique on its own
	// link while Diode matches an IP address by address and VRF. Set true to
	// send them. No prefix is derived from them either way, and
	// emit_ip_addresses false still sends no address.
	EmitIPv6LinkLocalAddresses *bool `yaml:"emit_ipv6_link_local_addresses,omitempty"`

	// Tri-state pointer; unset defaults to TRUE — link-aggregation
	// membership is read from IEEE8023-LAG-MIB dot3adAggPortTable and each
	// member port's Interface.lag is set to its aggregate interface. Set
	// false to leave lag unset and skip the table walk.
	EmitLagMembership *bool `yaml:"emit_lag_membership,omitempty"`

	// Tri-state pointer; unset defaults to TRUE — Device.name is emitted
	// from SNMP sysName, matching legacy behaviour. Set false to suppress
	// the name on the matched device so continual discovery under
	// Assurance stops proposing hostname renames when sysName differs from
	// the NetBox name. Only takes effect when the device is matchable
	// another way (netbox_id / source_match, or asset_tag); otherwise the
	// name is kept and a warning is logged.
	EmitDeviceName *bool `yaml:"emit_device_name,omitempty"`

	// When true AND no explicit defaults.prefix.scope_* is set,
	// defaults.site cascades to Prefix scope site and defaults.location
	// to Prefix scope location (the more specific location wins).
	// Defaults to false. Mirrors device-discovery.
	PropagateDefaultsToPrefixScope *bool `yaml:"propagate_defaults_to_prefix_scope,omitempty"`

	// Tri-state pointer; nil / "auto" select the legacy heuristic (ifDescr
	// preferred, ifName promoted when ifDescr is empty or a hardware
	// description). "ifname" / "ifdescr" force the NetBox Interface.Name
	// source, each falling back to the other field when its primary is
	// empty for a given interface. Unknown values normalize to "auto"
	// (with a warning) at policy parse.
	InterfaceNameSource *string `yaml:"interface_name_source,omitempty"`

	// Associates a derived prefix with the VLAN of the SVI-style interface
	// its address lives on. "off" (default) or "svi-name", which emits
	// only when the parsed VLAN exists in the device's own VLAN database.
	//
	// Off by default because the association cannot be retracted: the
	// reconciler never diffs a field the payload omits, so a value written
	// once cannot later be cleared by discovery, and while this is on any
	// manual correction is overwritten on the next poll.
	EmitPrefixVlan *string `yaml:"emit_prefix_vlan,omitempty"`
}

// PrefixEmissionEnabled returns the effective emit_prefixes toggle,
// defaulting to TRUE.
func (o *Options) PrefixEmissionEnabled() bool {
	return o == nil || o.EmitPrefixes == nil || *o.EmitPrefixes
}

// IPAddressEmissionEnabled returns the effective emit_ip_addresses toggle,
// defaulting to TRUE.
func (o *Options) IPAddressEmissionEnabled() bool {
	return o == nil || o.EmitIPAddresses == nil || *o.EmitIPAddresses
}

// HostPrefixEmissionEnabled returns the effective emit_host_prefixes
// toggle, defaulting to FALSE — the opposite of PrefixEmissionEnabled,
// because a /32 or /128 prefix only restates an address already emitted
// as an IPAddress entity (unless emit_ip_addresses is false).
func (o *Options) HostPrefixEmissionEnabled() bool {
	return o != nil && o.EmitHostPrefixes != nil && *o.EmitHostPrefixes
}

// IPv6LinkLocalAddressEmissionEnabled returns the effective
// emit_ipv6_link_local_addresses toggle, defaulting to FALSE.
func (o *Options) IPv6LinkLocalAddressEmissionEnabled() bool {
	return o != nil && o.EmitIPv6LinkLocalAddresses != nil && *o.EmitIPv6LinkLocalAddresses
}

// LagMembershipEnabled returns the effective emit_lag_membership toggle,
// defaulting to TRUE.
func (o *Options) LagMembershipEnabled() bool {
	return o == nil || o.EmitLagMembership == nil || *o.EmitLagMembership
}

// DeviceNameEmissionEnabled returns the effective emit_device_name
// toggle, defaulting to TRUE.
func (o *Options) DeviceNameEmissionEnabled() bool {
	return o == nil || o.EmitDeviceName == nil || *o.EmitDeviceName
}

// PrefixVlanMode returns the effective emit_prefix_vlan mode, defaulting to
// "off". An unrecognised value returns "off" rather than erroring, so a typo
// disables the feature instead of writing guesses into NetBox.
func (o *Options) PrefixVlanMode() string {
	if o == nil || o.EmitPrefixVlan == nil {
		return "off"
	}
	switch strings.ToLower(strings.TrimSpace(*o.EmitPrefixVlan)) {
	case "svi-name":
		return "svi-name"
	default:
		return "off"
	}
}

// PrefixScopeCascadeEnabled returns the effective
// propagate_defaults_to_prefix_scope toggle, defaulting to false.
func (o *Options) PrefixScopeCascadeEnabled() bool {
	return o != nil && o.PropagateDefaultsToPrefixScope != nil && *o.PropagateDefaultsToPrefixScope
}

// VrfDiscoveryEnabled returns the effective discover_vrfs toggle,
// defaulting to false.
func (o *Options) VrfDiscoveryEnabled() bool {
	return o != nil && o.DiscoverVrfs != nil && *o.DiscoverVrfs
}

// AssetTagDiscoveryEnabled returns the effective discover_asset_tags
// toggle, defaulting to false.
func (o *Options) AssetTagDiscoveryEnabled() bool {
	return o != nil && o.DiscoverAssetTags != nil && *o.DiscoverAssetTags
}

// CableDiscoveryEnabled returns the effective discover_cables toggle,
// defaulting to false.
func (o *Options) CableDiscoveryEnabled() bool {
	return o != nil && o.DiscoverCables != nil && *o.DiscoverCables
}

// CablesRequireBothEndsEnabled returns the effective
// cables_require_both_ends toggle, defaulting to false.
func (o *Options) CablesRequireBothEndsEnabled() bool {
	return o != nil && o.CablesRequireBothEnds != nil && *o.CablesRequireBothEnds
}

// ModuleDiscoveryMode returns the effective mode, defaulting to "off".
func (o *Options) ModuleDiscoveryMode() string {
	if o == nil || o.DiscoverModules == nil {
		return DiscoverModulesOff
	}
	return *o.DiscoverModules
}

// InterfaceNameSourceMode returns the configured interface-name source
// verbatim, defaulting to "auto" when unset. Unknown values are normalized
// to "auto" (with a warning) at policy parse (Manager.applyDefaults), not here.
func (o *Options) InterfaceNameSourceMode() string {
	if o == nil || o.InterfaceNameSource == nil {
		return InterfaceNameSourceAuto
	}
	return *o.InterfaceNameSource
}

// PolicyConfig represents the configuration of a policy
type PolicyConfig struct {
	Schedule            *string  `yaml:"schedule,omitempty"`
	Defaults            Defaults `yaml:"defaults"`
	Timeout             int      `yaml:"timeout"`
	SNMPTimeout         int      `yaml:"snmp_timeout"`
	SNMPProbeTimeout    int      `yaml:"snmp_probe_timeout"`
	Retries             int      `yaml:"retries"`
	LookupExtensionsDir string   `yaml:"lookup_extensions_dir,omitempty"`
	Options             Options  `yaml:"options,omitempty"`
}

// Policy represents a snmp-discovery policy
type Policy struct {
	Config PolicyConfig `yaml:"config"`
	Scope  Scope        `yaml:"scope"`
}

// Policies represents a collection of snmp-discovery policies
type Policies struct {
	Policies map[string]Policy `mapstructure:"policies"`
}

// Mapping represents the structure of the mapping YAML file
type Mapping struct {
	Entries []MappingEntry `yaml:"entries"`
}

// MappingEntry represents a single entry in the mapping YAML file
type MappingEntry struct {
	OID            string         `yaml:"oid"`
	Entity         string         `yaml:"entity"`
	Field          string         `yaml:"field"`
	Description    string         `yaml:"description"`
	MappingEntries []MappingEntry `yaml:"mapping_entries"`
	IdentifierSize int            `yaml:"identifier_size"`
	IndexKind      string         `yaml:"index_kind"`
	Relationship   Relationship   `yaml:"relationship"`
	Vendor         string         `yaml:"vendor,omitempty"`
}

// Relationship represents a relationship between two entities
type Relationship struct {
	Type  string `yaml:"type"`
	Field string `yaml:"field"`
}
