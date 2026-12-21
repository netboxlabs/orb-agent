package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"go.yaml.in/yaml/v4"

	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/config"
)

// Manager represents the policy manager
type Manager struct {
	policies map[string]*Runner
	client   diode.Client
	logger   *slog.Logger
	ctx      context.Context
	runStore *RunStore
}

// NewManager returns a new policy manager
func NewManager(ctx context.Context, logger *slog.Logger, client diode.Client) *Manager {
	return &Manager{
		ctx:      ctx,
		client:   client,
		logger:   logger,
		policies: make(map[string]*Runner),
		runStore: NewRunStore(),
	}
}

// ParsePolicies parses the policies from the request
func (m *Manager) ParsePolicies(data []byte) (map[string]config.Policy, error) {
	var payload config.Policies
	if err := yaml.Unmarshal(data, &payload); err != nil {
		return nil, err
	}
	config.WarnUnknownPolicyKeys(data, m.logger)

	if len(payload.Policies) == 0 {
		return nil, errors.New("no policies found in the request")
	}
	for _, name := range slices.Sorted(maps.Keys(payload.Policies)) {
		policy := payload.Policies[name]
		if err := errors.Join(policy.Config.Defaults.Validate(), policy.Scope.Validate()); err != nil {
			return nil, fmt.Errorf("%s : %w", name, err)
		}
	}

	return payload.Policies, nil
}

// HasPolicy checks if the policy exists
func (m *Manager) HasPolicy(name string) bool {
	_, ok := m.policies[name]
	return ok
}

// StartPolicy starts the policy
func (m *Manager) StartPolicy(name string, policy config.Policy) error {
	if len(policy.Scope.Targets) == 0 {
		return fmt.Errorf("%s : no targets found in the policy", name)
	}

	if !m.HasPolicy(name) {
		r, err := NewRunner(m.ctx, m.logger, name, policy, m.client, m.runStore)
		if err != nil {
			return err
		}

		r.Start()
		m.policies[name] = r
	}
	return nil
}

// StopPolicy stops the policy and drops it. A stop that reports an error is
// logged and the policy dropped all the same, so its name can start again.
func (m *Manager) StopPolicy(name string) {
	r, ok := m.policies[name]
	if !ok {
		return
	}
	if err := r.Stop(); err != nil {
		m.logger.Warn("policy removed, but its stop reported an error", "policy", name, "error", err)
	}
	delete(m.policies, name)
}

// Stop stops every policy
func (m *Manager) Stop() {
	for name := range m.policies {
		m.StopPolicy(name)
	}
}

// GetCapabilities returns the capabilities of network-discovery
func (m *Manager) GetCapabilities() []string {
	return []string{"targets, ports, exclude_ports, timing, fast_mode, ping_scan, top_ports, scan_types, max_retries"}
}

// Status represents the status of a policy with its runs
type Status struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "unknown" if there are no runs, "running" if any run is in-flight, otherwise the latest run's status
	Runs   []*Run `json:"runs"`
}

// deriveStatus returns "unknown" when runs is empty, "running" if any run is still running,
// and otherwise the latest run's status. Expects runs in chronological order (oldest first),
// as stored by RunStore.CreateRun.
func deriveStatus(runs []*Run) string {
	if len(runs) == 0 {
		return "unknown"
	}
	for _, r := range runs {
		if r.Status == RunStatusRunning {
			return string(RunStatusRunning)
		}
	}
	// Last element is the most recent run (append order = chronological)
	return string(runs[len(runs)-1].Status)
}

// GetPolicyStatuses returns all policies with their status and runs
func (m *Manager) GetPolicyStatuses() []Status {
	allRuns := m.runStore.GetAllPoliciesWithRuns()

	statuses := make([]Status, 0)

	// Get statuses for all policies that have runners
	for name := range m.policies {
		runs := m.runStore.GetRunsForPolicy(name)
		statuses = append(statuses, Status{
			Name:   name,
			Status: deriveStatus(runs),
			Runs:   runs,
		})
	}

	// Also include policies that have runs but no active runner
	for name, runs := range allRuns {
		if !m.HasPolicy(name) {
			statuses = append(statuses, Status{
				Name:   name,
				Status: deriveStatus(runs),
				Runs:   runs,
			})
		}
	}

	return statuses
}
