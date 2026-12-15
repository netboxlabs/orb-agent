package configmgr

import (
	"os"
	"os/exec"
	"testing"

	gitv5 "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/agent/config"
)

// head returns the commit the repository's current branch points at.
func (r *policyRepo) head(t *testing.T) plumbing.Hash {
	t.Helper()
	ref, err := r.repo.Head()
	require.NoError(t, err)
	return ref.Hash()
}

// rewindTo moves the current branch back to hash and discards the commits
// after it, as a force-push of an older commit does.
func (r *policyRepo) rewindTo(t *testing.T, hash plumbing.Hash) {
	t.Helper()
	worktree, err := r.repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, worktree.Reset(&gitv5.ResetOptions{Commit: hash, Mode: gitv5.HardReset}))
}

// The remote branch is force-pushed so that the new tip is not a descendant
// of the old one. The next poll has to follow it.
func TestGitPollFollowsAForcePushedBranch(t *testing.T) {
	beName, be := registerRecordingBackend(t, true)
	repo := newPolicyRepo(t, map[string]string{
		"selector.yaml": selecting("a.yaml"),
		"a.yaml":        policyFile(beName, "alpha", "v1"),
	})
	agent := startGitAgent(t, repo, beName, be, false)
	base := repo.head(t)

	// A normal fast-forward still works.
	be.reset()
	repo.commit(t, map[string]string{"a.yaml": policyFile(beName, "alpha", "v2")})
	agent.poll()
	requireUpdatedOnce(t, be, "alpha", 2)
	assert.Equal(t, map[string]any{"key": "v2"}, be.callsFor("alpha")[1].Data)

	// A poll with nothing new changes nothing.
	be.reset()
	agent.poll()
	assert.Empty(t, be.callsFor("alpha"))

	// Force-push: drop v2 and replace it with a different commit on v1.
	repo.rewindTo(t, base)
	repo.commit(t, map[string]string{"a.yaml": policyFile(beName, "alpha", "rewritten")})
	rewritten := repo.head(t)

	be.reset()
	agent.poll()
	ref, err := agent.gc.repo.Reference(plumbing.NewBranchReferenceName(agent.gc.config.Branch), true)
	require.NoError(t, err)
	assert.Equal(t, rewritten, ref.Hash(), "the local branch follows the force-pushed branch")
	requireUpdatedOnce(t, be, "alpha", 3)
	assert.Equal(t, map[string]any{"key": "rewritten"}, be.callsFor("alpha")[1].Data)
}

// The remote branch is reset to its parent: the new tip is an ancestor of
// the old one, so there is nothing new to download, only a ref to move back.
func TestGitPollFollowsABranchResetToItsParent(t *testing.T) {
	beName, be := registerRecordingBackend(t, true)
	repo := newPolicyRepo(t, map[string]string{
		"selector.yaml": selecting("a.yaml"),
		"a.yaml":        policyFile(beName, "alpha", "v1"),
	})
	parent := repo.head(t)
	repo.commit(t, map[string]string{"a.yaml": policyFile(beName, "alpha", "v2")})
	agent := startGitAgent(t, repo, beName, be, false)

	repo.rewindTo(t, parent)
	be.reset()
	agent.poll()

	ref, err := agent.gc.repo.Reference(plumbing.NewBranchReferenceName(agent.gc.config.Branch), true)
	require.NoError(t, err)
	assert.Equal(t, parent, ref.Hash(), "the local branch follows the branch back to its parent")
	calls := be.callsFor("alpha")
	require.NotEmpty(t, calls, "the rolled-back policy is applied")
	assert.Equal(t, map[string]any{"key": "v1"}, calls[len(calls)-1].Data)
}

// The system-git fetch used for Azure DevOps has to follow a force-pushed
// branch, and a branch reset to its parent, as well.
func TestFetchWithSystemGitFollowsAForcePushedBranch(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("system git not found")
	}
	repo := newPolicyRepo(t, map[string]string{"a.yaml": "v1\n"})
	branch := func() string {
		ref, err := repo.repo.Head()
		require.NoError(t, err)
		return ref.Name().Short()
	}()
	base := repo.head(t)

	gc := &gitConfigManager{
		logger: testOutputLogger(t),
		config: config.GitManager{URL: repo.url(), Branch: branch},
	}
	dir, local, err := gc.cloneWithSystemGit(branch)
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	gc.tempDir, gc.repo = dir, local

	localTip := func() plumbing.Hash {
		ref, err := local.Reference(plumbing.NewBranchReferenceName(branch), true)
		require.NoError(t, err)
		return ref.Hash()
	}

	// Fast-forward.
	repo.commit(t, map[string]string{"a.yaml": "v2\n"})
	require.NoError(t, gc.fetchWithSystemGit())
	assert.Equal(t, repo.head(t), localTip())

	// Up to date.
	require.NoError(t, gc.fetchWithSystemGit())
	assert.Equal(t, repo.head(t), localTip())

	// Force-push to a commit that does not descend from the old tip.
	repo.rewindTo(t, base)
	repo.commit(t, map[string]string{"a.yaml": "rewritten\n"})
	require.NoError(t, gc.fetchWithSystemGit())
	assert.Equal(t, repo.head(t), localTip())

	// Reset to the parent.
	repo.commit(t, map[string]string{"a.yaml": "v3\n"})
	require.NoError(t, gc.fetchWithSystemGit())
	repo.rewindTo(t, base)
	require.NoError(t, gc.fetchWithSystemGit())
	assert.Equal(t, base, localTip())
}
