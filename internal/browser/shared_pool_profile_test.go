package browser

import (
	"os"
	"testing"
)

func TestSharedPoolProfilesAreUniqueAndRemovedOnStop(t *testing.T) {
	dataDir := t.TempDir()
	first, err := newSharedPoolProfile(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newSharedPoolProfile(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("shared pools reused the same profile: %s", first)
	}
	info, err := os.Stat(first)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("shared pool profile mode = %o, want 0700", info.Mode().Perm())
	}
	stopSharedPool(&sharedBrowserPool{profilePath: first, stop: func() {}})
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("stopped shared pool profile still exists: %v", err)
	}
	if _, err := os.Stat(second); err != nil {
		t.Fatalf("stopping one pool removed another profile: %v", err)
	}
}

func TestPromotedSharedSessionTakesProfileOwnership(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	profilePath, err := newSharedPoolProfile(manager.config.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	options := OpenOptions{AccountID: 71, ProfileKey: "account:71", AllowedOrigins: []string{"https://site.test"}}
	accountPath, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := &sharedBrowserPool{profilePath: profilePath}
	manager.sharedPool = pool
	manager.active[accountPath] = true
	lease := &managedSession{
		Session: &rodSession{options: options},
		manager: manager,
		options: options,
		pool:    pool,
	}
	if err := lease.PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
	}
	underlying := lease.Session.(*rodSession)
	if underlying.ownedProfilePath != profilePath {
		t.Fatalf("promoted session did not take profile ownership: %q", underlying.ownedProfilePath)
	}
	if pool.profilePath != "" {
		t.Fatalf("shared pool retained promoted profile ownership: %q", pool.profilePath)
	}
}
