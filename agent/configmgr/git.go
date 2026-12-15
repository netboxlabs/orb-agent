package configmgr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/go-co-op/gocron/v2"
	gitv5 "github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/config"
	"github.com/netboxlabs/orb-agent/agent/policymgr"
	"github.com/netboxlabs/orb-agent/agent/redact"
)

var _ Manager = (*gitConfigManager)(nil)

type gitConfigManager struct {
	logger           *slog.Logger
	pMgr             policymgr.PolicyManager
	config           config.GitManager
	scheduler        gocron.Scheduler
	repo             *gitv5.Repository
	lastRef          plumbing.Hash
	authMethod       transport.AuthMethod
	matchPolicyPaths []string
	namespace        uuid.UUID
	tempDir          string         // non-empty when using system git fallback (Azure DevOps)
	githubApp        *githubAppAuth // non-nil when auth is github_app; also stored in authMethod
}

// GitAuthMode is the authentication method the Git ConfigManager uses against
// the policy repository, taken verbatim from config_manager.sources.git.auth.
type GitAuthMode string

// Supported values of GitAuthMode. Anything else is a typo and is rejected at
// startup rather than silently falling back to unauthenticated access.
const (
	// GitAuthNone is the zero value: no auth, for public repositories.
	GitAuthNone GitAuthMode = ""
	// GitAuthBasic is HTTPS with a username and a password or token.
	GitAuthBasic GitAuthMode = "basic"
	// GitAuthSSH is an SSH private key, or the SSH agent when no key is set.
	GitAuthSSH GitAuthMode = "ssh"
	// GitAuthGitHubApp mints short-lived GitHub App installation tokens.
	GitAuthGitHubApp GitAuthMode = "github_app"
)

// annotateAuthError attaches the last GitHub App token failure to a go-git
// error. When SetAuth cannot mint, go-git only ever reports
// transport.ErrAuthenticationRequired, which does not say why.
func (gc *gitConfigManager) annotateAuthError(err error) error {
	if err == nil || gc.githubApp == nil {
		return err
	}
	if mintErr := gc.githubApp.lastError(); mintErr != nil {
		return fmt.Errorf("%w (github_app token refresh also failed: %v)", err, mintErr)
	}
	return err
}

// requireReadableUserInfo refuses a URL whose credential no parser reads as
// user info, but as a host or a port, which go-git and git would look up and
// quote in their errors: user info that holds an unescaped / ? or #, or a %
// that starts no escape, and user info in a URL with no scheme. Such a URL
// cannot reach the repository. The error masks all of it before its last @.
// An @ in a path is not refused: it is not user info. Neither is a URL Go
// cannot parse for another reason: system git may take it, and go-git's
// error names the cause.
func requireReadableUserInfo(rawURL string) error {
	if !strings.Contains(rawURL, "@") {
		return nil
	}
	var start int
	switch scheme := strings.Index(rawURL, "://"); {
	case scheme >= 0:
		start = scheme + len("://")
		if !userInfoSpills(rawURL, authority(rawURL[start:])) {
			return nil
		}
	case strings.HasPrefix(rawURL, "//"):
		start = len("//")
		if !strings.Contains(authority(rawURL[start:]), "@") {
			return nil
		}
	default:
		// An scp-like URL, user@host:path, has no : before its @ and one
		// after it. Without that : git and go-git read it as a local path.
		head, _, _ := strings.Cut(rawURL, "/")
		if at := strings.LastIndex(head, "@"); at < 0 || !strings.Contains(head[:at], ":") && strings.Contains(head[at:], ":") {
			return nil
		}
	}
	masked := rawURL[:start] + redact.MaskedSecret + rawURL[strings.LastIndex(rawURL, "@"):]
	return fmt.Errorf("url %q: what comes before its last @ is not read as user info; percent-encode each "+
		"/ ? # or %% in its user and password, and give it a scheme, as in https://", masked)
}

// userInfoSpills reports whether the user info of rawURL, a URL with a scheme
// and the given authority, is read as part of something else.
func userInfoSpills(rawURL, authority string) bool {
	u, err := url.Parse(rawURL)
	var escapeErr url.EscapeError
	switch {
	case err == nil:
		return u.User == nil && strings.Contains(u.RawQuery+u.Fragment, "@")
	case errors.As(err, &escapeErr):
		at := strings.LastIndex(authority, "@")
		return at >= 0 && strings.Contains(authority[:at], string(escapeErr))
	default:
		// The @ is past the authority: the credential is read as its host,
		// or as a port.
		return !strings.Contains(authority, "@")
	}
}

// authority returns what s, a URL from after its //, holds before its path,
// query or fragment.
func authority(s string) string {
	if end := strings.IndexAny(s, "/?#"); end >= 0 {
		return s[:end]
	}
	return s
}

// maskURLIn returns err with the user info of the repository URL masked
// wherever its message writes the URL: go-git's errors write the URL of the
// request they failed, and git's write the URL it asks a password for.
func (gc *gitConfigManager) maskURLIn(err error) error {
	if err == nil {
		return nil
	}
	if msg := redact.URLIn(err.Error(), gc.config.URL); msg != err.Error() {
		return errors.New(msg)
	}
	return err
}

type (
	policyPath string
	policyData map[string]map[string]any
	policyKey  struct {
		Backend string
		Name    string
	}
)

func (gc *gitConfigManager) readPolicies(tree *object.Tree, matchingPolicies []string) (map[policyPath]policyData, error) {
	policiesByPath := make(map[policyPath]policyData)
	allPolicies := make(map[string]map[string]any)
	for _, path := range matchingPolicies {
		// Try to get the exact file from the tree
		file, err := tree.File(path)
		if err != nil {
			return nil, errors.New("policy file not found: " + path)
		}

		reader, err := file.Reader()
		if err != nil {
			return nil, fmt.Errorf("failed to read %s: %w", path, err)
		}
		defer func() {
			if err := reader.Close(); err != nil {
				gc.logger.Error("failed to close file", "error", err)
			}
		}()

		data, err := io.ReadAll(reader)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s: %w", path, err)
		}

		var policies map[string]map[string]any
		if err = yaml.Unmarshal(data, &policies); err != nil {
			return nil, fmt.Errorf("failed to parse %s: %w", path, err)
		}

		for beName, policy := range policies {
			if _, ok := allPolicies[beName]; !ok {
				allPolicies[beName] = make(map[string]any)
			}
			for pName, data := range policy {
				if _, ok := allPolicies[beName][pName]; ok {
					return nil, errors.New("policy already exists for backend: " + pName)
				}
				allPolicies[beName][pName] = data
			}
		}
		policiesByPath[policyPath(path)] = policies
	}
	return policiesByPath, nil
}

func (gc *gitConfigManager) removePolicies(policiesByPath map[policyPath]policyData) {
	// Build a lookup map from policiesByPath
	definedPolicies := make(map[policyKey]struct{})
	for _, policies := range policiesByPath {
		for beName, newPolicy := range policies {
			for pName := range newPolicy {
				key := policyKey{Backend: beName, Name: pName}
				definedPolicies[key] = struct{}{}
			}
		}
	}

	appliedPolicies, err := gc.pMgr.GetRepo().GetAll()
	if err != nil {
		gc.logger.Error("failed to get applied policies", "error", err)
		return
	}

	// Remove policies that are not in the matching policies
	for _, policy := range appliedPolicies {
		key := policyKey{Backend: policy.Backend, Name: policy.Name}
		if _, exists := definedPolicies[key]; !exists {
			if err := gc.pMgr.RemovePolicy(policy.ID, policy.Name, policy.Backend); err != nil {
				gc.logger.Error("failed to remove policy", "error", err)
			}
		}
	}
}

// applyPolicies hands each policy to the policy manager. A policy it does
// not hold yet goes as version 1, which the policy manager applies as a new
// policy; one it holds goes as the version after the stored one, which the
// policy manager applies as an update.
func (gc *gitConfigManager) applyPolicies(policies policyData, backends map[string]backend.Backend) error {
	for beName, policy := range policies {
		if _, ok := backends[beName]; !ok {
			return errors.New("backend not found: " + beName)
		}
		for pName, data := range policy {
			policyID := uuid.NewSHA1(gc.namespace, []byte(pName+beName)).String()
			version := int32(1)
			if stored, err := gc.pMgr.GetRepo().Get(policyID); err == nil {
				version = stored.Version + 1
			}
			payload := config.PolicyPayload{
				ID:        policyID,
				Action:    "manage",
				Name:      pName,
				DatasetID: uuid.NewString(),
				Backend:   beName,
				Version:   version,
				Data:      data,
			}
			gc.pMgr.ManagePolicy(payload)
		}
	}

	return nil
}

// processSelector reads and matches the root selector.yaml against the agent's metadata
func (gc *gitConfigManager) processSelector(file *object.File, cfg config.Config) ([]string, error) {
	reader, err := file.Reader()
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", file.Name, err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			gc.logger.Error("failed to close file", "error", err)
		}
	}()

	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", file.Name, err)
	}

	var selectors map[string]struct {
		Selector map[string]string `yaml:"selector"`
		Policies map[string]struct {
			Enabled *bool  `yaml:"enabled"`
			Path    string `yaml:"path"`
		} `yaml:"policies"`
	}
	if err = yaml.Unmarshal(data, &selectors); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", file.Name, err)
	}

	// Use a set (map) to store unique policy paths
	policyPathsSet := make(map[string]struct{})

	// Iterate through all selectors and collect all matching ones
	for selectorName, entry := range selectors {
		matches := true
		for key, value := range entry.Selector {
			if cfgValue, exists := cfg.OrbAgent.Labels[key]; !exists || cfgValue != value {
				matches = false
				break
			}
		}
		if matches {
			gc.logger.Info("Selector matched", "selector", selectorName)
			for pName, policy := range entry.Policies {
				if policy.Enabled != nil && !*policy.Enabled {
					continue
				}
				if _, exists := policyPathsSet[policy.Path]; exists {
					gc.logger.Warn("Policy path already exists", "selector", selectorName,
						"policy", pName, "path", policy.Path)
				}
				policyPathsSet[policy.Path] = struct{}{}
			}
		}
	}

	// Convert map keys to a slice
	var policyPaths []string
	for path := range policyPathsSet {
		policyPaths = append(policyPaths, path)
	}

	return policyPaths, nil
}

func (gc *gitConfigManager) schedule(cfg config.Config, backends map[string]backend.Backend) {
	gc.logger.Debug("Running scheduled Git Config Manager task")

	// Fetch latest updates from remote
	if gc.tempDir != "" {
		// Azure DevOps fallback: use system git
		if err := gc.fetchWithSystemGit(); err != nil {
			gc.logger.Error("Failed to fetch latest changes", "error", gc.maskURLIn(err))
			return
		}
	} else {
		err := gc.repo.Fetch(&gitv5.FetchOptions{
			RemoteName:      "origin",
			Auth:            gc.authMethod,
			InsecureSkipTLS: gc.config.SkipTLS,
			// The leading + lets a force-pushed or reset branch update the local ref.
			RefSpecs: []gitconfig.RefSpec{"+refs/heads/*:refs/heads/*"},
		})
		if err != nil && err != gitv5.NoErrAlreadyUpToDate {
			gc.logger.Error("Failed to fetch latest changes", "error", gc.maskURLIn(gc.annotateAuthError(err)))
			return
		}
	}

	// Get the latest reference (HEAD)
	ref, err := gc.repo.Reference(plumbing.ReferenceName("refs/heads/"+gc.config.Branch), true)
	if err != nil {
		gc.logger.Error("Failed to get latest branch reference", "error", err)
		return
	}

	// Check if HEAD has changed
	if gc.lastRef == ref.Hash() {
		gc.logger.Debug("No changes detected in remote repository")
		return
	}

	// Get the latest commit
	commit, err := gc.repo.CommitObject(ref.Hash())
	if err != nil {
		gc.logger.Error("Failed to get commit object", "error", err)
		return
	}

	tree, err := commit.Tree()
	if err != nil {
		gc.logger.Error("Failed to get commit tree", "error", err)
		return
	}

	selectorFile, err := tree.File("selector.yaml")
	if err != nil {
		gc.logger.Warn("selector.yaml not found in latest commit")
		gc.removePolicies(make(map[policyPath]policyData))
		gc.matchPolicyPaths = make([]string, 0)
		gc.lastRef = ref.Hash()
		return
	}

	// Get the last commit's tree
	oldCommit, err := gc.repo.CommitObject(gc.lastRef)
	if err != nil {
		gc.logger.Error("Failed to get old commit object", "error", err)
		return
	}

	oldTree, err := oldCommit.Tree()
	if err != nil {
		gc.logger.Error("Failed to get old commit tree", "error", err)
		return
	}

	// Check for file changes
	changes, err := oldTree.Diff(tree)
	if err != nil {
		gc.logger.Error("Failed to get diff", "error", err)
		return
	}

	// Update last seen commit hash
	gc.lastRef = ref.Hash()

	matchingPolicies, err := gc.processSelector(selectorFile, cfg)
	if err != nil {
		gc.logger.Error("Failed to process selector", "error", err)
		return
	}

	// Check if selector.yaml or policies has changed
	changed := make(map[string]bool, len(changes))
	for _, change := range changes {
		changed[change.To.Name] = true
	}
	if !changed["selector.yaml"] && !slices.ContainsFunc(matchingPolicies, func(path string) bool { return changed[path] }) {
		gc.logger.Info("No changes in selector.yaml or policies")
		return
	}

	policiesByPath, err := gc.readPolicies(tree, matchingPolicies)
	if err != nil {
		gc.logger.Error("Failed to read policies", "error", err)
		return
	}

	// Remove policies that are not in the matching policies
	gc.removePolicies(policiesByPath)

	// Apply the files the selector now matches and did not before, and the
	// matched files this commit changed, each once: a file can be both, and a
	// policy sent twice is applied as a new policy and then, at once, as an
	// update of itself.
	for _, path := range matchingPolicies {
		if slices.Contains(gc.matchPolicyPaths, path) && !changed[path] {
			continue
		}
		if err = gc.applyPolicies(policiesByPath[policyPath(path)], backends); err != nil {
			gc.logger.Error("failed to apply policies", "error", err)
		}
	}

	gc.matchPolicyPaths = matchingPolicies
}

// Start clones the repository and applies the policies its selector.yaml
// matches. Its error masks the user info of the repository URL.
func (gc *gitConfigManager) Start(ctx context.Context, cfg config.Config, backends map[string]backend.Backend) error {
	return gc.maskURLIn(gc.start(ctx, cfg, backends))
}

func (gc *gitConfigManager) start(ctx context.Context, cfg config.Config, backends map[string]backend.Backend) error {
	var err error
	var startOK bool
	gc.config = cfg.OrbAgent.ConfigManager.Sources.Git

	if gc.config.URL == "" {
		return errors.New("URL is required for Git Config Manager")
	}
	gc.config.URL, err = config.ResolveEnv(gc.config.URL)
	if err != nil {
		return err
	}
	if err = requireReadableUserInfo(gc.config.URL); err != nil {
		return err
	}

	switch GitAuthMode(gc.config.Auth) {
	case GitAuthNone:
	case GitAuthBasic:
		if gc.config.Password, err = config.ResolveEnv(gc.config.Password); err != nil {
			return err
		}
		gc.authMethod = &http.BasicAuth{
			Username: gc.config.Username,
			Password: gc.config.Password,
		}
	case GitAuthSSH:
		if gc.config.PrivateKey != "" {
			if gc.config.Password, err = config.ResolveEnv(gc.config.Password); err != nil {
				return err
			}
			gc.authMethod, err = ssh.NewPublicKeysFromFile("git", gc.config.PrivateKey, gc.config.Password)
		} else {
			gc.authMethod, err = ssh.NewSSHAgentAuth("git")
		}
	case GitAuthGitHubApp:
		if err = requireGitHubHTTPSURL(gc.config.URL); err != nil {
			return err
		}
		if gc.githubApp, err = newGitHubAppAuth(gc.logger, gc.config.URL, gc.config.GitHubApp, gc.config.SkipTLS); err != nil {
			return err
		}
		// Mint once now so a bad key, app id or installation id fails startup with
		// a specific error, the same way basic and ssh fail fast. SetAuth returns
		// no error, so this is the only place those problems can be surfaced.
		if _, err = gc.githubApp.token(ctx); err != nil {
			return err
		}
		gc.authMethod = gc.githubApp
	default:
		return fmt.Errorf(
			"unsupported git auth mode %q; expected basic, ssh, github_app, or empty",
			gc.config.Auth,
		)
	}

	if err != nil {
		return err
	}

	var branchName string

	if IsAzureDevOpsURL(gc.config.URL) {
		gc.logger.Info("Azure DevOps URL detected, using system git fallback", "url", redact.URL(gc.config.URL))
		branchName = gc.config.Branch // may be empty; cloneWithSystemGit handles that

		var dir string
		dir, gc.repo, err = gc.cloneWithSystemGit(branchName)
		if err != nil {
			return err
		}
		gc.tempDir = dir
		defer func() {
			if !startOK {
				_ = os.RemoveAll(gc.tempDir)
				gc.tempDir = ""
			}
		}()

		// If no branch was specified, read the actual branch from HEAD
		if branchName == "" {
			head, err := gc.repo.Head()
			if err != nil {
				return fmt.Errorf("failed to read HEAD after system git clone: %w", err)
			}
			branchName = head.Name().Short()
			gc.logger.Info("detected default branch", "branch", branchName)
		}
	} else {
		// Open an in-memory repository
		repo, err := gitv5.Init(memory.NewStorage(), nil)
		if err != nil {
			return err
		}

		// Add the remote
		if _, err = repo.CreateRemote(&gitconfig.RemoteConfig{
			Name: "origin",
			URLs: []string{gc.config.URL},
		}); err != nil {
			return err
		}

		// Fetch all branches and references
		if err = repo.Fetch(&gitv5.FetchOptions{
			RemoteName:      "origin",
			Auth:            gc.authMethod,
			InsecureSkipTLS: gc.config.SkipTLS,
		}); err != nil && err != gitv5.NoErrAlreadyUpToDate {
			return gc.annotateAuthError(err)
		}

		// Get the remote reference list
		remote, err := repo.Remote("origin")
		if err != nil {
			return err
		}

		refs, err := remote.List(&gitv5.ListOptions{Auth: gc.authMethod, InsecureSkipTLS: gc.config.SkipTLS})
		if err != nil {
			return gc.annotateAuthError(err)
		}

		// Find the default branch
		branchName = gc.config.Branch
		if branchName == "" {
			for _, ref := range refs {
				if ref.Name().IsBranch() {
					branchName = ref.Name().Short()
					gc.logger.Info("detected default branch", "branch", branchName)
					break
				}
			}

			if branchName == "" {
				return errors.New("failed to detect default branch, repository might be empty")
			}
		}

		gc.logger.Info("cloning repository", "url", redact.URL(gc.config.URL), "branch", branchName)

		// Now clone the repository with the determined branch
		gc.repo, err = gitv5.Clone(memory.NewStorage(), nil, &gitv5.CloneOptions{
			Auth:            gc.authMethod,
			URL:             gc.config.URL,
			ReferenceName:   plumbing.NewBranchReferenceName(branchName),
			SingleBranch:    true,
			InsecureSkipTLS: gc.config.SkipTLS,
		})
		if err != nil {
			return gc.annotateAuthError(err)
		}
	}

	gc.config.Branch = branchName
	gc.namespace = uuid.NewSHA1(uuid.Nil, []byte(gc.config.URL))

	ref, err := gc.repo.Head()
	if err != nil {
		return err
	}

	// Get the latest commit
	gc.lastRef = ref.Hash()
	commit, err := gc.repo.CommitObject(gc.lastRef)
	if err != nil {
		return err
	}

	// Get the tree (file structure) of the commit
	tree, err := commit.Tree()
	if err != nil {
		return err
	}

	// Locate the selector.yaml file in the root directory
	selectorFile, err := tree.File("selector.yaml")
	if err != nil {
		return errors.New("selector.yaml not found in repository root")
	}

	// Process the selector file
	matchingPolicies, err := gc.processSelector(selectorFile, cfg)
	if err != nil {
		return err
	}
	if matchingPolicies == nil {
		if gc.config.Schedule == nil {
			return errors.New("no policies match the selector; skipping policy application")
		}
		gc.logger.Info("No matching policies were found; scheduler will retry policy application", "schedule", *gc.config.Schedule)
	}

	// Read all policies
	policiesByPath, err := gc.readPolicies(tree, matchingPolicies)
	if err != nil {
		return err
	}

	// Apply the matched policies
	for path, policies := range policiesByPath {
		gc.logger.Info("Applying policies from " + string(path))
		if err = gc.applyPolicies(policies, backends); err != nil {
			return err
		}
	}

	gc.matchPolicyPaths = matchingPolicies

	// start scheduler
	if gc.config.Schedule != nil {
		s, err := gocron.NewScheduler()
		if err != nil {
			return err
		}
		gc.scheduler = s
		task := gocron.NewTask(gc.schedule, cfg, backends)
		if _, err = gc.scheduler.NewJob(gocron.CronJob(*gc.config.Schedule, false), task,
			gocron.WithSingletonMode(gocron.LimitModeReschedule)); err != nil {
			return err
		}
		gc.scheduler.Start()
	}

	startOK = true
	return nil
}

// GetContext returns a context for git config manager (no-op for now).
func (gc *gitConfigManager) GetContext(ctx context.Context) context.Context {
	return ctx
}

// Stop cleans up resources held by the git config manager.
func (gc *gitConfigManager) Stop(_ context.Context) error {
	if gc.tempDir != "" {
		if err := os.RemoveAll(gc.tempDir); err != nil {
			gc.logger.Error("failed to remove git temp dir", "path", gc.tempDir, "error", err)
		}
		gc.tempDir = ""
	}
	return nil
}
