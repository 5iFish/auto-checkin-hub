package browser

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/proto"
)

type retainedTestSession struct {
	Session
	closed     bool
	alive      bool
	restored   []byte
	captured   []byte
	restoreErr error
}

func (s *retainedTestSession) Close() error { s.closed = true; return nil }
func (s *retainedTestSession) Alive() bool  { return s.alive }
func (s *retainedTestSession) RestoreResidentState(state []byte) error {
	if s.restoreErr != nil {
		return s.restoreErr
	}
	s.restored = append([]byte(nil), state...)
	return nil
}
func (s *retainedTestSession) CaptureResidentState() ([]byte, error) {
	return append([]byte(nil), s.captured...), nil
}

func persistentTestOptions(accountID int64) OpenOptions {
	return OpenOptions{AccountID: accountID, ProfileKey: fmt.Sprintf("account:%d", accountID), AllowedOrigins: []string{"https://site.test"}}
}

func TestPersistentLeaseReusesSessionWithoutClosingIt(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{8}})
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8", AllowedOrigins: []string{"https://site.test"}}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{alive: true}
	entry := &persistentSession{session: underlying, options: options, accountID: 8}
	manager.persistent[path] = entry
	lease, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if lease.(*persistentLease).Session != underlying {
		t.Fatal("manager did not reuse the resident session")
	}
	lease.(PersistentStateReporter).ReportState(State{Challenge: true})
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if underlying.closed {
		t.Fatal("job lease closed the resident browser")
	}
	if entry.leased {
		t.Fatal("job lease did not release its account lock")
	}
	statuses := manager.PersistentStatuses()
	if len(statuses) != 1 || !statuses[0].Alive || !statuses[0].Observed || !statuses[0].Challenge {
		t.Fatalf("persistent browser status lost observed state: %+v", statuses)
	}
}

func TestPersistentSessionRejectsConcurrentLeaseAndSupportsReset(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{8}})
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8", AllowedOrigins: []string{"https://site.test"}}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{alive: true}
	manager.persistent[path] = &persistentSession{session: underlying, options: options, accountID: 8, leased: true}
	if _, err := manager.Open(context.Background(), options); err == nil {
		t.Fatal("concurrent lease was accepted")
	}
	if err := manager.ResetPersistent(8); err == nil {
		t.Fatal("active session reset was accepted")
	}
	manager.persistent[path].leased = false
	if err := manager.ResetPersistent(8); err != nil {
		t.Fatal(err)
	}
	if !underlying.closed {
		t.Fatal("reset did not close the resident browser")
	}
	if manager.persistent[path] != nil {
		t.Fatal("reset left the session cached")
	}
}

func TestLoginRequiredAndChallengePersistentSessionIsReused(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: "missing-chromium", AutoResidentAccountIDs: []int64{8}})
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8", AllowedOrigins: []string{"https://site.test"}}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{alive: true}
	entry := &persistentSession{session: underlying, options: options, accountID: 8, loginRequired: true, challenge: true}
	manager.persistent[path] = entry
	lease, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if lease.(*persistentLease).Session != underlying {
		t.Fatal("valid resident browser was not reused after login/challenge observation")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if underlying.closed {
		t.Fatal("login/challenge state closed a live browser")
	}
	if manager.persistent[path] != entry {
		t.Fatal("login/challenge state replaced the resident session")
	}
}

func TestDeadPersistentSessionIsRebuilt(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{8}})
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8", AllowedOrigins: []string{"https://site.test"}}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{}
	manager.persistent[path] = &persistentSession{session: underlying, options: options, accountID: 8}
	rebuilt := &retainedTestSession{alive: true}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return rebuilt, nil }
	lease, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if !underlying.closed {
		t.Fatal("dead browser session was not discarded")
	}
	if lease.(*persistentLease).Session != rebuilt || manager.persistent[path].session != rebuilt {
		t.Fatal("dead browser session was not replaced with a fresh live session")
	}
}

func TestPersistentStatusDoesNotReportDeadSessionAsResident(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{8}})
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8"}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	manager.persistent[path] = &persistentSession{session: &retainedTestSession{alive: false}, options: options, accountID: 8, observed: true, loginRequired: true}
	statuses := manager.PersistentStatuses()
	if len(statuses) != 1 || statuses[0].Resident || statuses[0].Alive || !statuses[0].Observed || !statuses[0].LoginRequired {
		t.Fatalf("dead session status is inconsistent: %+v", statuses)
	}
}

func TestPersistentSessionIsOptIn(t *testing.T) {
	manager := NewManager(Config{AutoResidentAccountIDs: []int64{8, 10}})
	if !manager.persistentEnabled(8) || !manager.persistentEnabled(10) {
		t.Fatal("configured accounts are not persistent")
	}
	if manager.persistentEnabled(9) {
		t.Fatal("unconfigured account became persistent")
	}
}

func TestBlockedSessionPromotionRetainsExactSession(t *testing.T) {
	var persisted []int64
	manager := NewManager(Config{DataDir: t.TempDir(), PersistResident: func(id int64, resident bool) error {
		if resident {
			persisted = append(persisted, id)
		}
		return nil
	}})
	options := OpenOptions{AccountID: 41, ProfileKey: "account:41", AllowedOrigins: []string{"https://site.test"}}
	underlying := &retainedTestSession{alive: true}
	path, _ := ProfilePath(manager.config.DataDir, options.ProfileKey)
	manager.active[path] = true
	lease := &managedSession{Session: underlying, manager: manager, options: options}
	state := State{URL: "https://site.test/login", LoginRequired: true}
	if err := lease.PromoteResident(state); err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if underlying.closed {
		t.Fatal("promoted browser session was closed")
	}
	entry := manager.persistent[path]
	if entry == nil || entry.session != underlying || entry.leased || !entry.loginRequired {
		t.Fatalf("promoted session was not retained and released: %+v", entry)
	}
	if len(persisted) != 1 || persisted[0] != 41 || !manager.PersistentConfigured(41) {
		t.Fatalf("automatic resident marker missing: persisted=%v statuses=%+v", persisted, manager.PersistentStatuses())
	}
	if len(manager.PersistentStatuses()) != 1 || manager.PersistentStatuses()[0].AccountID != 41 {
		t.Fatalf("unexpected resident status: %+v", manager.PersistentStatuses())
	}
}

func TestPersistedAutoResidentMarkerEnablesRestartProfileReuse(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{42}})
	options := OpenOptions{AccountID: 42, ProfileKey: "account:42", AllowedOrigins: []string{"https://site.test"}}
	underlying := &retainedTestSession{alive: true}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return underlying, nil }
	lease, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if lease.(*persistentLease).Session != underlying {
		t.Fatal("restart did not open the persisted resident profile")
	}
	if err := lease.Close(); err != nil || underlying.closed {
		t.Fatalf("resident profile did not survive its job lease: err=%v closed=%t", err, underlying.closed)
	}
}

func TestResidentStateIsRestoredAfterManagerRestart(t *testing.T) {
	dataDir := t.TempDir()
	stored := []byte(`{"cookies":[{"name":"session","value":"encrypted-upstream"}]}`)
	manager := NewManager(Config{DataDir: dataDir, AutoResidentAccountIDs: []int64{77}, LoadResidentState: func(id int64) ([]byte, error) {
		if id != 77 {
			t.Fatalf("unexpected account id %d", id)
		}
		return stored, nil
	}})
	rebuilt := &retainedTestSession{alive: true}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return rebuilt, nil }
	lease, err := manager.Open(context.Background(), OpenOptions{AccountID: 77, ProfileKey: "account:77", AllowedOrigins: []string{"https://site.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(rebuilt.restored) != string(stored) {
		t.Fatalf("persisted session state was not restored: %s", rebuilt.restored)
	}
	_ = lease.Close()
}

func TestResetClearsPersistedAutoResidentMarker(t *testing.T) {
	var resident, cleared bool
	dataDir := t.TempDir()
	manager := NewManager(Config{
		DataDir:                dataDir,
		AutoResidentAccountIDs: []int64{43},
		PersistResident: func(_ int64, enabled bool) error {
			resident = enabled
			return nil
		},
		ClearResidentState: func(accountID int64) error {
			cleared = accountID == 43
			return nil
		},
	})
	path, err := ProfilePath(dataDir, "account:43")
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareProfileDirectory(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "Cookies"), []byte("login-state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.ResetPersistent(43); err != nil {
		t.Fatal(err)
	}
	if resident || manager.PersistentConfigured(43) {
		t.Fatal("explicit reset did not clear the automatic resident marker")
	}
	if !cleared {
		t.Fatal("explicit reset did not clear persisted resident state")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("explicit reset did not remove the resident profile: %v", err)
	}
}

func TestResidentBrowserLimitEvictsLeastRecentlyUsedIdleSession(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{8, 10}})
	if manager.maxResidents != 1 {
		t.Fatalf("default resident limit = %d, want 1", manager.maxResidents)
	}
	first := &retainedTestSession{alive: true}
	second := &retainedTestSession{alive: true}
	opened := []*retainedTestSession{first, second}
	next := 0
	manager.openSession = func(context.Context, OpenOptions) (Session, error) {
		if next >= len(opened) {
			return nil, errors.New("unexpected persistent browser open")
		}
		session := opened[next]
		next++
		return session, nil
	}
	firstLease, err := manager.Open(context.Background(), persistentTestOptions(8))
	if err != nil {
		t.Fatal(err)
	}
	if err := firstLease.Close(); err != nil {
		t.Fatal(err)
	}
	secondLease, err := manager.Open(context.Background(), persistentTestOptions(10))
	if err != nil {
		t.Fatal(err)
	}
	if !first.closed {
		t.Fatal("idle resident was not closed when the resident limit was reached")
	}
	if second.closed {
		t.Fatal("new resident was closed immediately")
	}
	firstPath, _ := ProfilePath(manager.config.DataDir, persistentTestOptions(8).ProfileKey)
	secondPath, _ := ProfilePath(manager.config.DataDir, persistentTestOptions(10).ProfileKey)
	if manager.persistent[firstPath] != nil || manager.persistent[secondPath] == nil {
		t.Fatalf("resident map did not keep only the newest session: %+v", manager.persistent)
	}
	statuses := map[int64]PersistentStatus{}
	for _, status := range manager.PersistentStatuses() {
		statuses[status.AccountID] = status
	}
	if statuses[8].Resident || !statuses[8].Configured {
		t.Fatalf("evicted account status should be configured but not resident: %+v", statuses[8])
	}
	if !statuses[10].Resident || !statuses[10].Active {
		t.Fatalf("new resident status is wrong: %+v", statuses[10])
	}
	if err := secondLease.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestResidentBrowserEvictsLeastRecentlyUsedIdleEntry(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{1, 2, 3, 4}})
	manager.maxResidents = 3
	now := time.Now()
	paths := map[int64]string{}
	sessions := map[int64]*retainedTestSession{}
	for _, item := range []struct {
		id  int64
		age time.Duration
	}{
		{id: 1, age: 3 * time.Hour},
		{id: 2, age: 2 * time.Hour},
		{id: 3, age: time.Hour},
	} {
		options := persistentTestOptions(item.id)
		path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
		if err != nil {
			t.Fatal(err)
		}
		session := &retainedTestSession{alive: true}
		paths[item.id] = path
		sessions[item.id] = session
		manager.persistent[path] = &persistentSession{session: session, options: options, profilePath: path, accountID: item.id, lastUsed: now.Add(-item.age)}
	}
	newest := &retainedTestSession{alive: true}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return newest, nil }
	newestOptions := persistentTestOptions(4)
	newestPath, err := ProfilePath(manager.config.DataDir, newestOptions.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := manager.Open(context.Background(), newestOptions)
	if err != nil {
		t.Fatal(err)
	}
	if !sessions[1].closed {
		t.Fatal("least recently used idle resident was not evicted")
	}
	if sessions[2].closed || sessions[3].closed {
		t.Fatal("a more recently used resident was evicted")
	}
	if manager.persistent[paths[1]] != nil || manager.persistent[paths[2]] == nil || manager.persistent[paths[3]] == nil {
		t.Fatalf("resident map retained the wrong idle entries: %+v", manager.persistent)
	}
	if manager.persistent[newestPath] == nil {
		t.Fatal("new resident was not recorded")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestResidentBrowserLimitDoesNotEvictActiveSession(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{8, 10}})
	activeOptions := persistentTestOptions(8)
	activePath, err := ProfilePath(manager.config.DataDir, activeOptions.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	active := &retainedTestSession{alive: true}
	manager.persistent[activePath] = &persistentSession{session: active, options: activeOptions, profilePath: activePath, accountID: 8, leased: true, lastUsed: time.Now().Add(-time.Hour)}
	opened := false
	manager.openSession = func(context.Context, OpenOptions) (Session, error) {
		opened = true
		return &retainedTestSession{alive: true}, nil
	}
	if _, err := manager.Open(context.Background(), persistentTestOptions(10)); err == nil {
		t.Fatal("open succeeded by evicting an active resident")
	}
	if opened {
		t.Fatal("new persistent browser was opened without capacity")
	}
	if active.closed || manager.persistent[activePath] == nil {
		t.Fatal("active resident was evicted")
	}
	if manager.residentPending != 0 {
		t.Fatalf("resident pending reservations leaked: %d", manager.residentPending)
	}
}

func TestEvictedResidentStateIsSavedAndRestoredOnReopen(t *testing.T) {
	saved := map[int64][]byte{}
	manager := NewManager(Config{
		DataDir:                t.TempDir(),
		AutoResidentAccountIDs: []int64{8, 10},
		SaveResidentState: func(accountID int64, state []byte) error {
			saved[accountID] = append([]byte(nil), state...)
			return nil
		},
		LoadResidentState: func(accountID int64) ([]byte, error) {
			return append([]byte(nil), saved[accountID]...), nil
		},
	})
	first := &retainedTestSession{alive: true, captured: []byte("state-8")}
	second := &retainedTestSession{alive: true, captured: []byte("state-10")}
	reopened := &retainedTestSession{alive: true}
	queues := map[int64][]*retainedTestSession{
		8:  {first, reopened},
		10: {second},
	}
	manager.openSession = func(_ context.Context, options OpenOptions) (Session, error) {
		queue := queues[options.AccountID]
		if len(queue) == 0 {
			return nil, fmt.Errorf("no test session for account %d", options.AccountID)
		}
		next := queue[0]
		queues[options.AccountID] = queue[1:]
		return next, nil
	}
	firstLease, err := manager.Open(context.Background(), persistentTestOptions(8))
	if err != nil {
		t.Fatal(err)
	}
	if err := firstLease.Close(); err != nil {
		t.Fatal(err)
	}
	secondLease, err := manager.Open(context.Background(), persistentTestOptions(10))
	if err != nil {
		t.Fatal(err)
	}
	if string(saved[8]) != "state-8" {
		t.Fatalf("evicted resident state was not saved: %q", saved[8])
	}
	if !first.closed {
		t.Fatal("evicted resident was not closed")
	}
	if err := secondLease.Close(); err != nil {
		t.Fatal(err)
	}
	reopenedLease, err := manager.Open(context.Background(), persistentTestOptions(8))
	if err != nil {
		t.Fatal(err)
	}
	if string(reopened.restored) != "state-8" {
		t.Fatalf("saved resident state was not restored: %q", reopened.restored)
	}
	if string(saved[10]) != "state-10" {
		t.Fatalf("second evicted resident state was not saved: %q", saved[10])
	}
	if !second.closed {
		t.Fatal("second evicted resident was not closed")
	}
	if err := reopenedLease.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestResidentOpenFailureReleasesReservedSlot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		openErr    error
		loadErr    error
		restoreErr error
	}{
		{name: "open", openErr: errors.New("open failed")},
		{name: "load", loadErr: errors.New("load failed")},
		{name: "restore", restoreErr: errors.New("restore failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loadState := []byte(nil)
			manager := NewManager(Config{
				DataDir:                t.TempDir(),
				AutoResidentAccountIDs: []int64{8, 10},
				LoadResidentState: func(accountID int64) ([]byte, error) {
					if tc.loadErr != nil && accountID == 10 {
						return nil, tc.loadErr
					}
					return append([]byte(nil), loadState...), nil
				},
			})
			first := &retainedTestSession{alive: true}
			manager.openSession = func(context.Context, OpenOptions) (Session, error) { return first, nil }
			firstLease, err := manager.Open(context.Background(), persistentTestOptions(8))
			if err != nil {
				t.Fatal(err)
			}
			if err := firstLease.Close(); err != nil {
				t.Fatal(err)
			}
			failed := &retainedTestSession{alive: true, restoreErr: tc.restoreErr}
			if tc.restoreErr != nil {
				loadState = []byte("saved-state")
			}
			manager.openSession = func(context.Context, OpenOptions) (Session, error) {
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return failed, nil
			}
			if _, err := manager.Open(context.Background(), persistentTestOptions(10)); err == nil {
				t.Fatal("expected persistent open failure")
			}
			if !first.closed {
				t.Fatal("idle resident was not retired before the failed open")
			}
			if tc.openErr == nil && !failed.closed {
				t.Fatal("session opened during failed initialization was not closed")
			}
			if len(manager.persistent) != 0 {
				t.Fatalf("failed open left resident entries: %+v", manager.persistent)
			}
			if manager.residentPending != 0 {
				t.Fatalf("reserved resident slot leaked: %d", manager.residentPending)
			}
			manager.config.LoadResidentState = nil
			retry := &retainedTestSession{alive: true}
			manager.openSession = func(context.Context, OpenOptions) (Session, error) { return retry, nil }
			retryLease, err := manager.Open(context.Background(), persistentTestOptions(10))
			if err != nil {
				t.Fatalf("resident slot stayed unavailable after failure: %v", err)
			}
			if err := retryLease.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOpenRetiresStaleResidentWhenCapacityIsBusy(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{8, 10}})
	staleOptions := persistentTestOptions(8)
	staleOptions.AllowedOrigins = []string{"https://old.test"}
	activeOptions := persistentTestOptions(10)
	stalePath, err := ProfilePath(manager.config.DataDir, staleOptions.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	activePath, err := ProfilePath(manager.config.DataDir, activeOptions.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	stale := &retainedTestSession{alive: true}
	active := &retainedTestSession{alive: true}
	manager.persistent[stalePath] = &persistentSession{session: stale, options: staleOptions, profilePath: stalePath, accountID: 8, lastUsed: time.Now().Add(-2 * time.Hour)}
	manager.persistent[activePath] = &persistentSession{session: active, options: activeOptions, profilePath: activePath, accountID: 10, leased: true, lastUsed: time.Now().Add(-time.Hour)}
	if _, err := manager.Open(context.Background(), persistentTestOptions(8)); err == nil {
		t.Fatal("open succeeded without an evictable resident slot")
	}
	if !stale.closed {
		t.Fatal("stale resident was leaked when capacity reservation failed")
	}
	if active.closed || manager.persistent[activePath] == nil {
		t.Fatal("active resident was evicted")
	}
	if manager.persistent[stalePath] != nil {
		t.Fatal("stale resident remained in the resident map")
	}
	if manager.residentPending != 0 {
		t.Fatalf("resident pending reservations leaked: %d", manager.residentPending)
	}
}

func TestSingleLifecycleNormalSessionRestoresSavesAndClosesBeforeReleasingSlot(t *testing.T) {
	saved := map[int64][]byte{}
	saved[51] = []byte(`{"cookies":[{"name":"cf","value":"initial","domain":"one.test","path":"/"}]}`)
	manager := NewManager(Config{
		DataDir: t.TempDir(),
		LoadResidentState: func(accountID int64) ([]byte, error) {
			return append([]byte(nil), saved[accountID]...), nil
		},
		SaveResidentState: func(accountID int64, state []byte) error {
			saved[accountID] = append([]byte(nil), state...)
			return nil
		},
	})
	first := &retainedTestSession{alive: true, captured: []byte(`{"cookies":[{"name":"cf","value":"updated-51","domain":"one.test","path":"/"}]}`)}
	second := &retainedTestSession{alive: true, captured: []byte(`{"cookies":[{"name":"cf","value":"updated-52","domain":"two.test","path":"/"}]}`)}
	queues := map[int64]*retainedTestSession{51: first, 52: second}
	manager.openSession = func(_ context.Context, options OpenOptions) (Session, error) {
		return queues[options.AccountID], nil
	}

	s1, err := manager.Open(context.Background(), OpenOptions{AccountID: 51, ProfileKey: "account:51", AllowedOrigins: []string{"https://one.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(first.restored) != `{"cookies":[{"name":"cf","value":"initial","domain":"one.test","path":"/"}]}` {
		t.Fatalf("normal session did not restore saved runtime_state: %q", first.restored)
	}
	// Global max 1 live Chromium: a second normal account cannot open while account 51 is active.
	if _, err := manager.Open(context.Background(), OpenOptions{AccountID: 52, ProfileKey: "account:52", AllowedOrigins: []string{"https://two.test"}}); err == nil {
		t.Fatal("second concurrent normal browser was allowed while max live Chromium is 1")
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}
	if !first.closed {
		t.Fatal("normal session did not close Chromium on Close()")
	}
	if string(saved[51]) != `{"cookies":[{"name":"cf","value":"updated-51","domain":"one.test","path":"/"}]}` {
		t.Fatalf("normal session did not persist latest runtime_state on Close(): %q", saved[51])
	}
	if manager.PersistentConfigured(51) {
		t.Fatal("non-blocked normal session should not be marked resident")
	}

	// Once account 51 closed and released the global slot, account 52 opens cleanly.
	s2, err := manager.Open(context.Background(), OpenOptions{AccountID: 52, ProfileKey: "account:52", AllowedOrigins: []string{"https://two.test"}})
	if err != nil {
		t.Fatalf("account 52 failed to open after account 51 closed: %v", err)
	}
	if err := s2.Close(); err != nil || !second.closed {
		t.Fatalf("account 52 did not close cleanly: err=%v closed=%t", err, second.closed)
	}
}

func TestSingleLifecycleNormalSessionEvictsIdleResidentAndPromotesInPlace(t *testing.T) {
	saved := map[int64][]byte{}
	persisted := map[int64]bool{}
	manager := NewManager(Config{
		DataDir:                t.TempDir(),
		AutoResidentAccountIDs: []int64{61},
		PersistResident: func(accountID int64, enabled bool) error {
			persisted[accountID] = enabled
			return nil
		},
		SaveResidentState: func(accountID int64, state []byte) error {
			saved[accountID] = append([]byte(nil), state...)
			return nil
		},
		LoadResidentState: func(accountID int64) ([]byte, error) {
			return append([]byte(nil), saved[accountID]...), nil
		},
	})
	resident61 := &retainedTestSession{alive: true, captured: []byte(`{"cookies":[{"name":"r61","value":"v61","domain":"site.test","path":"/"}]}`)}
	normal62 := &retainedTestSession{alive: true, captured: []byte(`{"cookies":[{"name":"n62","value":"v62","domain":"site.test","path":"/"}]}`)}
	reopened61 := &retainedTestSession{alive: true}
	queues := map[int64][]*retainedTestSession{
		61: {resident61, reopened61},
		62: {normal62},
	}
	manager.openSession = func(_ context.Context, options OpenOptions) (Session, error) {
		q := queues[options.AccountID]
		if len(q) == 0 {
			return nil, fmt.Errorf("unexpected open for account %d", options.AccountID)
		}
		queues[options.AccountID] = q[1:]
		return q[0], nil
	}

	// Open and release resident account 61 (remains live & idle).
	lease61, err := manager.Open(context.Background(), persistentTestOptions(61))
	if err != nil {
		t.Fatal(err)
	}
	if err := lease61.Close(); err != nil || resident61.closed {
		t.Fatalf("resident 61 did not stay alive after lease close: err=%v closed=%t", err, resident61.closed)
	}

	// Normal account 62 needs Chromium: idle resident 61 is saved + evicted first.
	lease62, err := manager.Open(context.Background(), persistentTestOptions(62))
	if err != nil {
		t.Fatal(err)
	}
	if !resident61.closed || string(saved[61]) == "" {
		t.Fatalf("idle resident 61 was not saved and evicted for normal account 62: closed=%t saved=%q", resident61.closed, saved[61])
	}

	// Account 62 hits a challenge and promotes in-place (exact same session, zero transfer).
	if err := lease62.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
	}
	if !persisted[62] || !manager.PersistentConfigured(62) {
		t.Fatal("in-place promotion did not persist resident marker for account 62")
	}
	if err := lease62.Close(); err != nil || normal62.closed {
		t.Fatalf("promoted session 62 must stay alive after Close(): err=%v closed=%t", err, normal62.closed)
	}

	// Reopening resident 61 evicts idle resident 62 (saving 62) and restores saved state for 61.
	lease61Again, err := manager.Open(context.Background(), persistentTestOptions(61))
	if err != nil {
		t.Fatal(err)
	}
	if !normal62.closed || string(saved[62]) == "" {
		t.Fatalf("promoted resident 62 was not saved and evicted: closed=%t saved=%q", normal62.closed, saved[62])
	}
	if string(reopened61.restored) != string(saved[61]) {
		t.Fatalf("reopened resident 61 did not restore evicted state: got %q want %q", reopened61.restored, saved[61])
	}
	_ = lease61Again.Close()
}

func TestDecodeResidentCookiesFiltersExpired(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()
	raw := []byte(fmt.Sprintf(`{"cookies":[
		{"name":"cf_clearance","value":"valid","domain":".site.test","path":"/","secure":true,"httpOnly":true,"expires":%d},
		{"name":"session","value":"sessval","domain":"site.test","session":true},
		{"name":"old","value":"expired","domain":"site.test","path":"/","expires":%d}
	]}`, future, past))
	cookies := DecodeResidentCookies(raw)
	if len(cookies) != 2 {
		t.Fatalf("expected 2 non-expired cookies, got %+v", cookies)
	}
	if cookies[0].Name != "cf_clearance" || cookies[1].Name != "session" || cookies[1].Path != "/" {
		t.Fatalf("unexpected decoded cookies: %+v", cookies)
	}
}

func TestTakeoverInputRejectsOutOfBoundsEvents(t *testing.T) {
	takeover := &persistentTakeover{}
	for _, event := range []TakeoverInput{
		{Type: "click", X: 1281, Y: 10},
		{Type: "wheel", DeltaY: 1201},
		{Type: "text", Text: string(make([]byte, 2049))},
		{Type: "key", Key: "a", Modifiers: 16},
		{Type: "unknown"},
	} {
		if err := takeover.Input(context.Background(), event); err == nil {
			t.Errorf("unsafe takeover event was accepted: %+v", event.Type)
		}
	}
}

func TestPersistentTakeoverCloseWithoutSessionOrManagerIsSafe(t *testing.T) {
	(&persistentTakeover{}).Close()
}

type recordedTakeoverMouse struct {
	events  []string
	pressed bool
}

func (mouse *recordedTakeoverMouse) MoveTo(point proto.Point) error {
	mouse.events = append(mouse.events, fmt.Sprintf("move:%.0f,%.0f:pressed=%t", point.X, point.Y, mouse.pressed))
	return nil
}

func (mouse *recordedTakeoverMouse) Down(button proto.InputMouseButton, clicks int) error {
	mouse.events = append(mouse.events, fmt.Sprintf("down:%s:%d", button, clicks))
	mouse.pressed = true
	return nil
}

func (mouse *recordedTakeoverMouse) Up(button proto.InputMouseButton, clicks int) error {
	mouse.events = append(mouse.events, fmt.Sprintf("up:%s:%d", button, clicks))
	mouse.pressed = false
	return nil
}

func TestTakeoverMouseDragDispatchesLeftButtonSequence(t *testing.T) {
	mouse := &recordedTakeoverMouse{}
	inputs := []TakeoverInput{
		{Type: "mouse_down", X: 100, Y: 200},
		{Type: "move", X: 150, Y: 220},
		{Type: "move", X: 300, Y: 240},
		{Type: "mouse_up", X: 300, Y: 240},
	}
	for _, event := range inputs {
		if err := validateTakeoverInput(event); err != nil {
			t.Fatalf("input %q rejected: %v", event.Type, err)
		}
		if event.Type == "move" {
			if err := mouse.MoveTo(proto.Point{X: event.X, Y: event.Y}); err != nil {
				t.Fatal(err)
			}
		} else if err := dispatchTakeoverMouse(mouse, event); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"move:100,200:pressed=false", "down:left:1", "move:150,220:pressed=true", "move:300,240:pressed=true", "move:300,240:pressed=true", "up:left:1"}
	if !reflect.DeepEqual(mouse.events, want) {
		t.Fatalf("mouse drag sequence mismatch: got %v, want %v", mouse.events, want)
	}
}

func TestTakeoverLoginClearedRequiresStablePositiveAppPage(t *testing.T) {
	goal := Goal{SessionOrigin: "https://account.example"}
	transient := State{URL: "https://account.example/dashboard", Ready: false, DocumentStatus: 200}
	candidate, samples, cleared := nextTakeoverLoginCandidate(transient, "", "", goal, "", 0)
	if cleared || candidate != "" || samples != 0 {
		t.Fatalf("loading page was treated as authenticated: %q %d %v", candidate, samples, cleared)
	}

	clearedPage := State{URL: "https://account.example/dashboard", Ready: true, PageObserved: true, DocumentStatus: 200}
	candidate, samples, cleared = nextTakeoverLoginCandidate(clearedPage, "Dashboard", "Welcome back", goal, candidate, samples)
	if cleared || samples != 1 {
		t.Fatal("a single transiently-clear observation was treated as authenticated")
	}
	candidate, samples, cleared = nextTakeoverLoginCandidate(clearedPage, "Dashboard", "Welcome back", goal, candidate, samples)
	if !cleared || samples != 2 {
		t.Fatal("two stable app-page observations did not confirm cleared login state")
	}

	for name, state := range map[string]State{
		"login form":       {URL: clearedPage.URL, Ready: true, PageObserved: true, DocumentStatus: 200, LoginRequired: true},
		"challenge":        {URL: clearedPage.URL, Ready: true, PageObserved: true, DocumentStatus: 200, Challenge: true},
		"login route":      {URL: "https://account.example/login", Ready: true, PageObserved: true, DocumentStatus: 200},
		"wrong origin":     {URL: "https://other.example/dashboard", Ready: true, PageObserved: true, DocumentStatus: 200},
		"missing document": {URL: clearedPage.URL, Ready: true, PageObserved: false, DocumentStatus: 0},
	} {
		if next, count, authenticated := nextTakeoverLoginCandidate(state, "Dashboard", "Welcome back", goal, candidate, samples); authenticated || next != "" || count != 0 {
			t.Errorf("%s was treated as authenticated: %q %d %v", name, next, count, authenticated)
		}
	}
}

func TestTakeoverKeyEventsIncludeCDPKeyMetadata(t *testing.T) {
	for _, test := range []struct {
		key      string
		code     string
		keyCode  int
		modifier uint
	}{
		{key: "Enter", code: "Enter", keyCode: 13},
		{key: "Tab", code: "Tab", keyCode: 9},
		{key: "Backspace", code: "Backspace", keyCode: 8},
		{key: "ArrowLeft", code: "ArrowLeft", keyCode: 37},
		{key: "a", code: "KeyA", keyCode: 65, modifier: 2},
	} {
		down, up, err := takeoverKeyEvents(test.key, test.modifier)
		if err != nil {
			t.Fatalf("key %q rejected: %v", test.key, err)
		}
		if down.Code != test.code || down.WindowsVirtualKeyCode != test.keyCode || down.NativeVirtualKeyCode != test.keyCode || down.Modifiers != int(test.modifier) {
			t.Errorf("keydown metadata incorrect for %q: %+v", test.key, down)
		}
		if test.key == "Enter" && (down.Type != "rawKeyDown" || down.Text != "") {
			t.Errorf("Enter must be sent as a non-printable key event: %+v", down)
		}
		if up.Type != "keyUp" || up.Code != test.code || up.WindowsVirtualKeyCode != test.keyCode {
			t.Errorf("keyup metadata incorrect for %q: %+v", test.key, up)
		}
	}
}

func TestResetPersistentReleasesLockDuringDBCallbacksAndRollsBackOnError(t *testing.T) {
	dataDir := t.TempDir()
	var manager *Manager
	failClear := true
	manager = NewManager(Config{
		DataDir:                dataDir,
		AutoResidentAccountIDs: []int64{88},
		PersistResident: func(accountID int64, enabled bool) error {
			// Must not deadlock when inspecting manager state while DB callback runs.
			_ = manager.PersistentStatuses()
			// Concurrent Open for the same account while resetting must be rejected.
			if _, err := manager.Open(context.Background(), persistentTestOptions(accountID)); err == nil {
				t.Errorf("concurrent Open succeeded while ResetPersistent was in progress")
			}
			return nil
		},
		ClearResidentState: func(accountID int64) error {
			if failClear {
				return errors.New("simulated db failure")
			}
			return nil
		},
	})
	options := persistentTestOptions(88)
	path, err := ProfilePath(dataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{alive: true}
	manager.persistent[path] = &persistentSession{session: underlying, options: options, accountID: 88}

	if err := manager.ResetPersistent(88); err == nil {
		t.Fatal("expected ResetPersistent to fail when ClearResidentState returns error")
	}
	if manager.persistent[path] == nil || manager.persistent[path].leased || underlying.closed {
		t.Fatalf("failed ResetPersistent must roll back lease and keep session intact: entry=%+v closed=%t", manager.persistent[path], underlying.closed)
	}

	failClear = false
	if err := manager.ResetPersistent(88); err != nil {
		t.Fatalf("second ResetPersistent failed: %v", err)
	}
	if !underlying.closed || manager.persistent[path] != nil || manager.PersistentConfigured(88) {
		t.Fatalf("successful ResetPersistent did not clear session/marker: closed=%t entry=%+v configured=%t", underlying.closed, manager.persistent[path], manager.PersistentConfigured(88))
	}
}
