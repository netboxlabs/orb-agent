package policy

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/gnmi"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/mapping"
)

func boolPtr(b bool) *bool { return &b }

func deviceOf(ents []diode.Entity) *diode.Device {
	for _, e := range ents {
		if d, ok := e.(*diode.Device); ok {
			return d
		}
	}
	return nil
}

// capture_config on: the captured CONFIG datastore is fetched once, redacted,
// and attached to the ingested Device as DeviceConfig.Running.
func TestRunnerCapturesAndRedactsConfig(t *testing.T) {
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)

	fake := &gnmi.FakeSession{
		Caps:            &gnmi.CapabilitiesResult{Vendor: "Arista"},
		OnChangeSupport: true,
		OnChangeStream: []gnmi.Notification{
			{Updates: []gnmi.Update{{Path: "/system/state/hostname", Value: "r1"}}},
			{SyncDone: true},
		},
		ConfigBytes: []byte(`{"openconfig-system:system":{"config":{"hostname":"r1","login-password":"s3cret"}}}`),
	}
	client := &recordingClient{}
	pol := config.Policy{
		Config: config.PolicyConfig{
			Mode: config.ModeOnChange, DebounceMs: 30,
			Defaults: config.Defaults{Site: "lab", Role: "router"},
			Options:  config.Options{CaptureConfig: boolPtr(true)},
		},
		Scope: config.Scope{Targets: []config.Target{{Host: "10.0.0.1:6030"}}},
	}
	r, err := NewRunner(context.Background(), slog.Default(), "p1", pol, client,
		&gnmi.FakeDialer{Session: fake}, store)
	require.NoError(t, err)
	r.Start()
	defer func() { require.NoError(t, r.Stop()) }()

	require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 20*time.Millisecond)

	dev := deviceOf(client.lastIngested())
	require.NotNil(t, dev)
	require.NotNil(t, dev.Config, "Device.Config must be set when capture_config is on")
	running := string(dev.Config.Running)
	assert.Contains(t, running, `"hostname":"r1"`, "non-secret config preserved")
	assert.Contains(t, running, "***", "secret leaf redacted")
	assert.NotContains(t, running, "s3cret", "plaintext secret must not survive redaction")
	assert.Nil(t, dev.Config.Startup, "no gNMI startup datastore")

	// Config is fetched once per connection regardless of flush count.
	assert.Equal(t, 1, fake.ConfigGets)
}

// capture_config on but GetConfig fails: the inventory flush still proceeds and
// the Device is ingested without config.
func TestRunnerConfigCaptureFailureDoesNotBlockFlush(t *testing.T) {
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)

	fake := &gnmi.FakeSession{
		Caps:            &gnmi.CapabilitiesResult{Vendor: "Arista"},
		OnChangeSupport: true,
		OnChangeStream: []gnmi.Notification{
			{Updates: []gnmi.Update{{Path: "/system/state/hostname", Value: "r1"}}},
			{SyncDone: true},
		},
		ConfigErr: errors.New("config datastore unavailable"),
	}
	client := &recordingClient{}
	pol := config.Policy{
		Config: config.PolicyConfig{
			Mode: config.ModeOnChange, DebounceMs: 30,
			Defaults: config.Defaults{Site: "lab", Role: "router"},
			Options:  config.Options{CaptureConfig: boolPtr(true)},
		},
		Scope: config.Scope{Targets: []config.Target{{Host: "10.0.0.1:6030"}}},
	}
	r, err := NewRunner(context.Background(), slog.Default(), "p1", pol, client,
		&gnmi.FakeDialer{Session: fake}, store)
	require.NoError(t, err)
	r.Start()
	defer func() { require.NoError(t, r.Stop()) }()

	require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 20*time.Millisecond)
	dev := deviceOf(client.lastIngested())
	require.NotNil(t, dev, "device must still be ingested despite config-capture failure")
	assert.Nil(t, dev.Config, "no config attached when GetConfig failed")
	require.NotNil(t, dev.Name)
	assert.Equal(t, "r1", *dev.Name)
}

// asset_tag as a gNMI path reference is resolved via a targeted Get (GetOnce)
// when the leaf is not in the subscribed snapshot, then attached to the Device.
func TestRunnerResolvesAssetTagByPathRef(t *testing.T) {
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)

	const assetPath = "/components/component[name=Chassis]/state/asset-id"
	fake := &gnmi.FakeSession{
		Caps:            &gnmi.CapabilitiesResult{Vendor: "Arista"},
		OnChangeSupport: true,
		OnChangeStream: []gnmi.Notification{
			{Updates: []gnmi.Update{{Path: "/system/state/hostname", Value: "r1"}}},
			{SyncDone: true},
		},
		// GetOnce (the targeted asset-tag fetch) returns the referenced leaf.
		GetResult: gnmi.Notification{Updates: []gnmi.Update{{Path: assetPath, Value: "RACK42-SLOT3"}}},
	}
	client := &recordingClient{}
	pol := config.Policy{
		Config: config.PolicyConfig{
			Mode: config.ModeOnChange, DebounceMs: 30,
			Defaults: config.Defaults{Site: "lab", Role: "router", AssetTag: assetPath},
		},
		Scope: config.Scope{Targets: []config.Target{{Host: "10.0.0.1:6030"}}},
	}
	r, err := NewRunner(context.Background(), slog.Default(), "p1", pol, client,
		&gnmi.FakeDialer{Session: fake}, store)
	require.NoError(t, err)
	r.Start()
	defer func() { require.NoError(t, r.Stop()) }()

	require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 20*time.Millisecond)
	dev := deviceOf(client.lastIngested())
	require.NotNil(t, dev)
	require.NotNil(t, dev.AssetTag, "asset_tag must be resolved from the path reference")
	assert.Equal(t, "RACK42-SLOT3", *dev.AssetTag)
}

// The device copy nested in the Device's primary IP carries the asset_tag too.
// AssignPrimaryIP makes that copy, and PruneNestedRefs never rebuilds it, so
// the asset_tag, a device matcher, has to be set before the copy is made.
func TestRunnerAssetTagOnPrimaryIPDevice(t *testing.T) {
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)

	const ipPath = "/interfaces/interface[name=Management1]/subinterfaces/subinterface[index=0]" +
		"/ipv4/addresses/address[ip=10.0.0.1]/state/prefix-length"
	fake := &gnmi.FakeSession{
		Caps:            &gnmi.CapabilitiesResult{Vendor: "Arista"},
		OnChangeSupport: true,
		OnChangeStream: []gnmi.Notification{
			{Updates: []gnmi.Update{
				{Path: "/system/state/hostname", Value: "r1"},
				{Path: ipPath, Value: 24},
			}},
			{SyncDone: true},
		},
	}
	client := &recordingClient{}
	pol := config.Policy{
		Config: config.PolicyConfig{
			Mode: config.ModeOnChange, DebounceMs: 30,
			Defaults: config.Defaults{Site: "lab", Role: "router", AssetTag: "RACK42-SLOT3"},
		},
		Scope: config.Scope{Targets: []config.Target{{Host: "10.0.0.1:6030"}}},
	}
	r, err := NewRunner(context.Background(), slog.Default(), "p1", pol, client,
		&gnmi.FakeDialer{Session: fake}, store)
	require.NoError(t, err)
	r.Start()
	defer func() { require.NoError(t, r.Stop()) }()

	require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 20*time.Millisecond)
	dev := deviceOf(client.lastIngested())
	require.NotNil(t, dev)
	require.NotNil(t, dev.AssetTag)
	nested := primaryIPDevice(t, dev)
	require.NotNil(t, nested.AssetTag, "the device copy in the primary IP must carry the asset_tag")
	assert.Equal(t, "RACK42-SLOT3", *nested.AssetTag)
}

// capture_config off (default): GetConfig is never called and no config is attached.
func TestRunnerConfigCaptureDisabled(t *testing.T) {
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)

	fake := &gnmi.FakeSession{
		Caps:            &gnmi.CapabilitiesResult{Vendor: "Arista"},
		OnChangeSupport: true,
		OnChangeStream: []gnmi.Notification{
			{Updates: []gnmi.Update{{Path: "/system/state/hostname", Value: "r1"}}},
			{SyncDone: true},
		},
		ConfigBytes: []byte(`{"x":1}`),
	}
	client := &recordingClient{}
	pol := config.Policy{
		Config: config.PolicyConfig{
			Mode: config.ModeOnChange, DebounceMs: 30,
			Defaults: config.Defaults{Site: "lab", Role: "router"},
		},
		Scope: config.Scope{Targets: []config.Target{{Host: "10.0.0.1:6030"}}},
	}
	r, err := NewRunner(context.Background(), slog.Default(), "p1", pol, client,
		&gnmi.FakeDialer{Session: fake}, store)
	require.NoError(t, err)
	r.Start()
	defer func() { require.NoError(t, r.Stop()) }()

	require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 20*time.Millisecond)
	dev := deviceOf(client.lastIngested())
	require.NotNil(t, dev)
	assert.Nil(t, dev.Config)
	assert.Equal(t, 0, fake.ConfigGets, "GetConfig must not be called when capture_config is off")
}

// The runner hands the policy's options to the translator: with
// emit_lag_membership off, the ingested member port has no LAG.
func TestRunnerHonoursEmitLagMembership(t *testing.T) {
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)

	for name, opts := range map[string]config.Options{"default": {}, "off": {EmitLagMembership: boolPtr(false)}} {
		t.Run(name, func(t *testing.T) {
			fake := &gnmi.FakeSession{
				Caps:            &gnmi.CapabilitiesResult{Vendor: "Arista"},
				OnChangeSupport: true,
				OnChangeStream: []gnmi.Notification{
					{Updates: []gnmi.Update{
						{Path: "/system/state/hostname", Value: "r1"},
						{Path: "/interfaces/interface[name=Ethernet1]/state/type", Value: "iana-if-type:ethernetCsmacd"},
						{Path: "/interfaces/interface[name=Ethernet1]/ethernet/state/aggregate-id", Value: "Port-Channel1"},
						{Path: "/interfaces/interface[name=Port-Channel1]/state/type", Value: "iana-if-type:ieee8023adLag"},
					}},
					{SyncDone: true},
				},
			}
			client := &recordingClient{}
			pol := config.Policy{
				Config: config.PolicyConfig{Mode: config.ModeOnChange, DebounceMs: 30, Options: opts},
				Scope:  config.Scope{Targets: []config.Target{{Host: "10.0.0.1:6030"}}},
			}
			r, err := NewRunner(context.Background(), slog.Default(), "p1", pol, client, &gnmi.FakeDialer{Session: fake}, store)
			require.NoError(t, err)
			r.Start()
			defer func() { require.NoError(t, r.Stop()) }()
			require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 20*time.Millisecond)

			var member *diode.Interface
			for _, e := range client.lastIngested() {
				if i, ok := e.(*diode.Interface); ok && i.Name != nil && *i.Name == "Ethernet1" {
					member = i
				}
			}
			require.NotNil(t, member)
			if name == "off" {
				require.Nil(t, member.Lag)
			} else {
				require.NotNil(t, member.Lag)
			}
		})
	}
}

// The runner hands the policy options to translation, and with emit_ip_addresses
// and emit_prefixes off the ingest carries neither, nor a primary IP.
func TestRunnerHonoursEmitIPAddressesAndPrefixes(t *testing.T) {
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)

	for name, opts := range map[string]config.Options{
		"default": {},
		"off":     {EmitIPAddresses: boolPtr(false), EmitPrefixes: boolPtr(false)},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &gnmi.FakeSession{
				Caps:            &gnmi.CapabilitiesResult{Vendor: "Arista"},
				OnChangeSupport: true,
				OnChangeStream: []gnmi.Notification{
					{Updates: []gnmi.Update{
						{Path: "/system/state/hostname", Value: "r1"},
						{Path: "/interfaces/interface[name=Ethernet1]/state/type", Value: "iana-if-type:ethernetCsmacd"},
						{Path: "/interfaces/interface[name=Ethernet1]/subinterfaces/subinterface[index=0]/ipv4/addresses/address[ip=10.0.0.1]/state/prefix-length", Value: 24},
					}},
					{SyncDone: true},
				},
			}
			client := &recordingClient{}
			pol := config.Policy{
				Config: config.PolicyConfig{Mode: config.ModeOnChange, DebounceMs: 30, Options: opts},
				Scope:  config.Scope{Targets: []config.Target{{Host: "10.0.0.1:6030"}}},
			}
			r, err := NewRunner(context.Background(), slog.Default(), "p1", pol, client, &gnmi.FakeDialer{Session: fake}, store)
			require.NoError(t, err)
			r.Start()
			defer func() { require.NoError(t, r.Stop()) }()
			require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 20*time.Millisecond)

			var addrs, prefixes int
			var device *diode.Device
			for _, e := range client.lastIngested() {
				switch v := e.(type) {
				case *diode.IPAddress:
					addrs++
				case *diode.Prefix:
					prefixes++
				case *diode.Device:
					device = v
				}
			}
			require.NotNil(t, device)
			if name == "off" {
				require.Zero(t, addrs)
				require.Zero(t, prefixes)
				require.Nil(t, device.PrimaryIp4)
			} else {
				require.Equal(t, 1, addrs)
				require.Equal(t, 1, prefixes)
				require.NotNil(t, device.PrimaryIp4)
			}
		})
	}
}
