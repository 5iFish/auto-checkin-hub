package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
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
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8", AllowedOrigins: []string{"https://site.test"}}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{}
	manager.persistent[path] = &persistentSession{session: underlying, options: options, profilePath: path, accountID: 8}
	rebuilt := &retainedTestSession{alive: true}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return rebuilt, nil }
	lease, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if !underlying.closed {
		t.Fatal("dead browser session was not discarded")
	}
	if lease.(*managedSession).Session != rebuilt || manager.activeNormal[path] != rebuilt {
		t.Fatal("dead browser session was not replaced with a fresh short-lived session")
	}
	if err := lease.Close(); err != nil || !rebuilt.closed {
		t.Fatalf("rebuilt non-blocked session did not close cleanly: err=%v closed=%t", err, rebuilt.closed)
	}
}

func TestPersistentStatusDoesNotReportDeadSessionAsResident(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8"}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	manager.persistent[path] = &persistentSession{session: &retainedTestSession{alive: false}, options: options, profilePath: path, accountID: 8, observed: true, loginRequired: true}
	statuses := manager.PersistentStatuses()
	if len(statuses) != 1 || statuses[0].Resident || statuses[0].Alive || !statuses[0].Observed || !statuses[0].LoginRequired {
		t.Fatalf("dead session status is inconsistent: %+v", statuses)
	}
}

func TestLegacyAutoResidentAccountIDsDoNotForceNormalResidency(t *testing.T) {
	saved := map[int64][]byte{}
	manager := NewManager(Config{
		DataDir:                t.TempDir(),
		AutoResidentAccountIDs: []int64{10, 8, 4, 2},
		SaveResidentState: func(accountID int64, state []byte) error {
			saved[accountID] = append([]byte(nil), state...)
			return nil
		},
	})
	defer manager.Close()
	if manager.PersistentConfigured(10) || manager.PersistentConfigured(8) {
		t.Fatal("legacy AutoResidentAccountIDs must not pre-mark accounts as resident")
	}
	underlying := &retainedTestSession{alive: true, captured: []byte(`{"cookies":[{"name":"sid","value":"ok","domain":"site.test","path":"/"}]}`)}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return underlying, nil }
	session, err := manager.Open(context.Background(), persistentTestOptions(10))
	if err != nil {
		t.Fatal(err)
	}
	if _, isManaged := session.(*managedSession); !isManaged {
		t.Fatalf("expected short-lived managedSession for non-resident account, got %T", session)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if !underlying.closed {
		t.Fatal("normal check-in session stayed open because of legacy AutoResidentAccountIDs")
	}
	if string(saved[10]) == "" {
		t.Fatal("normal check-in session did not save runtime_state on Close()")
	}
	if len(manager.PersistentStatuses()) != 0 {
		t.Fatalf("expected no resident sessions after normal completion, got %+v", manager.PersistentStatuses())
	}
}

func TestBlockedSessionPromotionRetainsExactSession(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()
	options := OpenOptions{AccountID: 41, ProfileKey: "account:41", AllowedOrigins: []string{"https://site.test"}}
	underlying := &retainedTestSession{alive: true}
	path, _ := ProfilePath(manager.config.DataDir, options.ProfileKey)
	manager.activeNormal[path] = underlying
	lease := &managedSession{Session: underlying, manager: manager, options: options, path: path}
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
	if !manager.PersistentConfigured(41) {
		t.Fatalf("promoted resident not reported as configured: statuses=%+v", manager.PersistentStatuses())
	}
	if len(manager.PersistentStatuses()) != 1 || manager.PersistentStatuses()[0].AccountID != 41 {
		t.Fatalf("unexpected resident status: %+v", manager.PersistentStatuses())
	}
}

func TestReusedResidentAutoClosesAndSavesStateOnUnblockedCompletion(t *testing.T) {
	saved := map[int64][]byte{}
	manager := NewManager(Config{
		DataDir: t.TempDir(),
		SaveResidentState: func(accountID int64, state []byte) error {
			saved[accountID] = append([]byte(nil), state...)
			return nil
		},
	})
	defer manager.Close()
	options := persistentTestOptions(42)
	underlying := &retainedTestSession{alive: true, captured: []byte(`{"cookies":[{"name":"auth","value":"fresh","domain":"site.test","path":"/"}]}`)}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return underlying, nil }

	// Step 1: initial run hits block -> promotes in-place and stays resident.
	first, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.(interface{ PromoteResident(State) error }).PromoteResident(State{LoginRequired: true}); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil || underlying.closed {
		t.Fatalf("blocked promoted session should stay alive: err=%v closed=%t", err, underlying.closed)
	}

	// Step 2: retry reuses the live resident, still hits challenge -> stays resident.
	second, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if second.(*persistentLease).Session != underlying {
		t.Fatal("second open did not reuse live resident")
	}
	second.(PersistentStateReporter).ReportState(State{Challenge: true})
	if err := second.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
	}
	if err := second.Close(); err != nil || underlying.closed {
		t.Fatalf("still-blocked reused resident should stay alive: err=%v closed=%t", err, underlying.closed)
	}

	// Step 3: third run reuses the live resident, succeeds without block -> saves state and closes!
	third, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if third.(*persistentLease).Session != underlying {
		t.Fatal("third open did not reuse live resident")
	}
	third.(PersistentStateReporter).ReportState(State{URL: "https://site.test/dashboard", Ready: true, PageObserved: true, DocumentStatus: 200})
	third.(interface{ MarkCompleted() }).MarkCompleted()
	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
	if !underlying.closed {
		t.Fatal("reused resident was not closed after unblocked completion")
	}
	if string(saved[42]) != string(underlying.captured) {
		t.Fatalf("reused resident did not save runtime_state before auto-close: got %q", saved[42])
	}
	if len(manager.PersistentStatuses()) != 0 || manager.PersistentConfigured(42) {
		t.Fatalf("completed resident was not removed from persistent map: %+v", manager.PersistentStatuses())
	}
}

func TestResidentStateIsRestoredAfterManagerRestart(t *testing.T) {
	dataDir := t.TempDir()
	stored := []byte(`{"cookies":[{"name":"session","value":"encrypted-upstream"}]}`)
	manager := NewManager(Config{DataDir: dataDir, LoadResidentState: func(id int64) ([]byte, error) {
		if id != 77 {
			t.Fatalf("unexpected account id %d", id)
		}
		return stored, nil
	}})
	defer manager.Close()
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

func TestResetClearsPersistedStateAndProfile(t *testing.T) {
	var cleared bool
	dataDir := t.TempDir()
	manager := NewManager(Config{
		DataDir: dataDir,
		ClearResidentState: func(accountID int64) error {
			cleared = accountID == 43
			return nil
		},
	})
	defer manager.Close()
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
	underlying := &retainedTestSession{alive: true}
	manager.persistent[path] = &persistentSession{session: underlying, profilePath: path, accountID: 43, lastActiveAt: time.Now()}
	if err := manager.ResetPersistent(43); err != nil {
		t.Fatal(err)
	}
	if !underlying.closed || manager.PersistentConfigured(43) {
		t.Fatal("explicit reset did not close and clear the resident session")
	}
	if !cleared {
		t.Fatal("explicit reset did not clear persisted resident state")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("explicit reset did not remove the resident profile: %v", err)
	}
}

func TestResidentBrowserLimitEvictsLeastRecentlyUsedIdleSession(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()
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
	if err := firstLease.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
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
		t.Fatal("new session was closed immediately")
	}
	if err := secondLease.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
	}
	firstPath, _ := ProfilePath(manager.config.DataDir, persistentTestOptions(8).ProfileKey)
	secondPath, _ := ProfilePath(manager.config.DataDir, persistentTestOptions(10).ProfileKey)
	if manager.persistent[firstPath] != nil || manager.persistent[secondPath] == nil {
		t.Fatalf("resident map did not keep only the newest session: %+v", manager.persistent)
	}
	statuses := manager.PersistentStatuses()
	if len(statuses) != 1 || statuses[0].AccountID != 10 || !statuses[0].Resident || !statuses[0].Active {
		t.Fatalf("unexpected resident statuses: %+v", statuses)
	}
	if err := secondLease.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestResidentBrowserEvictsLeastRecentlyUsedIdleEntry(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()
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
		manager.persistent[path] = &persistentSession{session: session, options: options, profilePath: path, accountID: item.id, lastActiveAt: now.Add(-item.age)}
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
	if manager.activeNormal[newestPath] == nil {
		t.Fatal("new session was not recorded in activeNormal")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestResidentBrowserLimitDoesNotEvictActiveSession(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()
	activeOptions := persistentTestOptions(8)
	activePath, err := ProfilePath(manager.config.DataDir, activeOptions.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	active := &retainedTestSession{alive: true}
	manager.persistent[activePath] = &persistentSession{session: active, options: activeOptions, profilePath: activePath, accountID: 8, leased: true, lastActiveAt: time.Now().Add(-time.Hour)}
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
		DataDir: t.TempDir(),
		SaveResidentState: func(accountID int64, state []byte) error {
			saved[accountID] = append([]byte(nil), state...)
			return nil
		},
		LoadResidentState: func(accountID int64) ([]byte, error) {
			return append([]byte(nil), saved[accountID]...), nil
		},
	})
	defer manager.Close()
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
	if err := firstLease.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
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
	if err := secondLease.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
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
				DataDir: t.TempDir(),
				LoadResidentState: func(accountID int64) ([]byte, error) {
					if tc.loadErr != nil && accountID == 10 {
						return nil, tc.loadErr
					}
					return append([]byte(nil), loadState...), nil
				},
			})
			defer manager.Close()
			first := &retainedTestSession{alive: true}
			manager.openSession = func(context.Context, OpenOptions) (Session, error) { return first, nil }
			firstLease, err := manager.Open(context.Background(), persistentTestOptions(8))
			if err != nil {
				t.Fatal(err)
			}
			if err := firstLease.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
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
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()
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
	manager.persistent[stalePath] = &persistentSession{session: stale, options: staleOptions, profilePath: stalePath, accountID: 8, lastActiveAt: time.Now().Add(-2 * time.Hour)}
	manager.persistent[activePath] = &persistentSession{session: active, options: activeOptions, profilePath: activePath, accountID: 10, leased: true, lastActiveAt: time.Now().Add(-time.Hour)}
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
	manager := NewManager(Config{
		DataDir: t.TempDir(),
		SaveResidentState: func(accountID int64, state []byte) error {
			saved[accountID] = append([]byte(nil), state...)
			return nil
		},
		LoadResidentState: func(accountID int64) ([]byte, error) {
			return append([]byte(nil), saved[accountID]...), nil
		},
	})
	defer manager.Close()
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

	// Open account 61, hit a challenge so it promotes in-place and remains live & idle.
	lease61, err := manager.Open(context.Background(), persistentTestOptions(61))
	if err != nil {
		t.Fatal(err)
	}
	if err := lease61.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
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
	if !manager.PersistentConfigured(62) {
		t.Fatal("in-place promotion did not register resident for account 62")
	}
	if err := lease62.Close(); err != nil || normal62.closed {
		t.Fatalf("promoted session 62 must stay alive after Close(): err=%v closed=%t", err, normal62.closed)
	}

	// Reopening account 61 evicts idle resident 62 (saving 62) and restores saved state for 61.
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

func formatMouseCDP(ev proto.InputDispatchMouseEvent) string {
	buttons := -1
	if ev.Buttons != nil {
		buttons = *ev.Buttons
	}
	return fmt.Sprintf("%s:%.0f,%.0f:btn=%s:btns=%d:clicks=%d", ev.Type, ev.X, ev.Y, ev.Button, buttons, ev.ClickCount)
}

func TestTakeoverMouseDragDispatchesLeftButtonSequence(t *testing.T) {
	var recorded []string
	takeover := &persistentTakeover{
		dispatchMouse: func(_ context.Context, ev proto.InputDispatchMouseEvent) error {
			recorded = append(recorded, formatMouseCDP(ev))
			return nil
		},
	}
	inputs := []TakeoverInput{
		{Type: "mouse_down", X: 100, Y: 200},
		{Type: "move", X: 150, Y: 220},
		{Type: "move", X: 300, Y: 240},
		{Type: "mouse_up", X: 300, Y: 240},
		{Type: "move", X: 310, Y: 240},
	}
	for _, event := range inputs {
		if err := takeover.Input(context.Background(), event); err != nil {
			t.Fatalf("input %q failed: %v", event.Type, err)
		}
		if event.Type == "mouse_down" && !takeover.IsPointerDown() {
			t.Fatal("IsPointerDown must be true after mouse_down")
		}
		if event.Type == "mouse_up" && takeover.IsPointerDown() {
			t.Fatal("IsPointerDown must be false after mouse_up")
		}
	}
	want := []string{
		"mouseMoved:100,200:btn=none:btns=0:clicks=0",
		"mousePressed:100,200:btn=left:btns=1:clicks=1",
		"mouseMoved:150,220:btn=left:btns=1:clicks=0",
		"mouseMoved:300,240:btn=left:btns=1:clicks=0",
		"mouseReleased:300,240:btn=left:btns=0:clicks=1",
		"mouseMoved:310,240:btn=none:btns=0:clicks=0",
	}
	if !reflect.DeepEqual(recorded, want) {
		t.Fatalf("mouse drag sequence mismatch:\ngot  %v\nwant %v", recorded, want)
	}

	// Duplicate mouse_down must release the previous press before pressing again,
	// and a single mouse_up must cleanly reset IsPointerDown to false.
	recorded = nil
	for _, event := range []TakeoverInput{
		{Type: "mouse_down", X: 120, Y: 180},
		{Type: "mouse_down", X: 140, Y: 180},
		{Type: "mouse_up", X: 200, Y: 180},
	} {
		if err := takeover.Input(context.Background(), event); err != nil {
			t.Fatalf("duplicate mouse_down input %q failed: %v", event.Type, err)
		}
	}
	if takeover.IsPointerDown() {
		t.Fatal("IsPointerDown remained true after single mouse_up following duplicate mouse_down")
	}
	wantDup := []string{
		"mouseMoved:120,180:btn=none:btns=0:clicks=0",
		"mousePressed:120,180:btn=left:btns=1:clicks=1",
		"mouseReleased:120,180:btn=left:btns=0:clicks=1",
		"mouseMoved:140,180:btn=none:btns=0:clicks=0",
		"mousePressed:140,180:btn=left:btns=1:clicks=1",
		"mouseMoved:200,180:btn=left:btns=1:clicks=0",
		"mouseReleased:200,180:btn=left:btns=0:clicks=1",
	}
	if !reflect.DeepEqual(recorded, wantDup) {
		t.Fatalf("duplicate mouse_down sequence mismatch:\ngot  %v\nwant %v", recorded, wantDup)
	}
}

func TestPersistentTakeoverCloseHonorsContextTimeoutAndCancel(t *testing.T) {
	var blockRelease atomic.Bool
	var sawDeadline atomic.Bool
	var sawRelease atomic.Bool
	takeover := &persistentTakeover{
		closeTimeout: 60 * time.Millisecond,
		dispatchMouse: func(ctx context.Context, ev proto.InputDispatchMouseEvent) error {
			if ev.Type == proto.InputDispatchMouseEventTypeMouseReleased && blockRelease.Load() {
				sawRelease.Store(true)
				if _, ok := ctx.Deadline(); ok {
					sawDeadline.Store(true)
				}
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		},
	}
	if err := takeover.Input(context.Background(), TakeoverInput{Type: "mouse_down", X: 50, Y: 60}); err != nil {
		t.Fatal(err)
	}
	if !takeover.IsPointerDown() {
		t.Fatal("expected IsPointerDown true before Close")
	}

	// Verify Input(ctx) also obeys caller context cancellation.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	takeover.dispatchMouse = func(ctx context.Context, ev proto.InputDispatchMouseEvent) error {
		if ev.Type == proto.InputDispatchMouseEventTypeMouseReleased && blockRelease.Load() {
			sawRelease.Store(true)
			if _, ok := ctx.Deadline(); ok {
				sawDeadline.Store(true)
			}
			<-ctx.Done()
			return ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	if err := takeover.Input(canceledCtx, TakeoverInput{Type: "move", X: 80, Y: 60}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected Input(canceledCtx) to return context.Canceled, got %v", err)
	}

	// Verify Close() bounds mouseReleased wait by closeTimeout instead of hanging forever.
	blockRelease.Store(true)
	start := time.Now()
	takeover.Close()
	elapsed := time.Since(start)
	if !sawRelease.Load() || !sawDeadline.Load() {
		t.Fatalf("Close did not dispatch mouseReleased with bounded deadline: sawRelease=%t sawDeadline=%t", sawRelease.Load(), sawDeadline.Load())
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("Close took too long (%v); timeout context did not propagate", elapsed)
	}
	if takeover.IsPointerDown() {
		t.Fatal("Close did not reset IsPointerDown")
	}
}

func TestPersistentTakeoverSliderDragMainAndCrossOriginIframe(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("requires Chromium")
	}
	const sliderScript = `
		const track = document.getElementById('track');
		const knob = document.getElementById('knob');
		const maxX = 300 - 42;
		const st = { dragging: false, startX: 0, offset: 0, solved: false, moveCount: 0, buttonsOneCount: 0, trustedCount: 0, hoverButtons: [] };
		window.__slider = st;
		const notify = () => {
			if (window.parent && window.parent !== window) {
				window.parent.postMessage({ type: 'iframe-slider', state: { ...st } }, '*');
			}
		};
		knob.addEventListener('mousedown', (e) => {
			if (e.button !== 0) return;
			st.dragging = true;
			st.startX = e.clientX - st.offset;
			notify();
		});
		window.addEventListener('mousemove', (e) => {
			if (!st.dragging) {
				st.hoverButtons.push(e.buttons);
				return;
			}
			st.moveCount += 1;
			if (e.buttons === 1) st.buttonsOneCount += 1;
			if (e.isTrusted) st.trustedCount += 1;
			if (e.buttons !== 1) {
				st.dragging = false;
				st.offset = 0;
				knob.style.left = '0px';
				notify();
				return;
			}
			st.offset = Math.max(0, Math.min(maxX, e.clientX - st.startX));
			knob.style.left = st.offset + 'px';
			notify();
		});
		window.addEventListener('mouseup', () => {
			if (!st.dragging) return;
			st.dragging = false;
			if (st.offset >= maxX - 5) st.solved = true;
			notify();
		});
	`
	iframeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body style="margin:0;padding:0;background:#fff">
			<div id="track" style="position:relative;width:300px;height:42px;background:#ddd">
				<div id="knob" style="position:absolute;left:0;top:0;width:42px;height:42px;background:#1a7f5a"></div>
			</div>
			<script>%s</script>
		</body></html>`, sliderScript)
	}))
	defer iframeServer.Close()

	mainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body style="margin:0;padding:0;background:#fff">
			<div id="track" style="position:relative;left:490px;top:120px;width:300px;height:42px;background:#ddd">
				<div id="knob" style="position:absolute;left:0;top:0;width:42px;height:42px;background:#1a7f5a"></div>
			</div>
			<iframe id="cap-frame" src="%s" style="position:absolute;left:490px;top:300px;width:300px;height:42px;border:0"></iframe>
			<script>
				window.__iframeSlider = null;
				window.addEventListener('message', (e) => {
					if (e.data && e.data.type === 'iframe-slider') window.__iframeSlider = e.data.state;
				});
				%s
			</script>
		</body></html>`, iframeServer.URL, sliderScript)
	}))
	defer mainServer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin, Headful: false})
	defer manager.Close()
	session, err := manager.Open(ctx, OpenOptions{
		ProfileKey:     "slider-drag-test",
		AllowedOrigins: []string{mainServer.URL, iframeServer.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Navigate(ctx, mainServer.URL); err != nil {
		t.Fatal(err)
	}
	rodSess := testRodSession(session)
	// Wait briefly for cross-origin iframe to finish loading.
	time.Sleep(300 * time.Millisecond)

	takeover := &persistentTakeover{session: rodSess}

	dragSlider := func(y float64) {
		t.Helper()
		// Start at center of 42px knob on a 300px track starting at x=490 -> x=511, drag to x=769 (258px full travel).
		if err := takeover.Input(ctx, TakeoverInput{Type: "mouse_down", X: 511, Y: y}); err != nil {
			t.Fatal(err)
		}
		for step := 1; step <= 8; step++ {
			x := 511 + float64(step)*(258.0/8.0)
			if err := takeover.Input(ctx, TakeoverInput{Type: "move", X: x, Y: y}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(16 * time.Millisecond)
		}
		if err := takeover.Input(ctx, TakeoverInput{Type: "mouse_up", X: 769, Y: y}); err != nil {
			t.Fatal(err)
		}
	}

	type sliderResult struct {
		Solved          bool    `json:"solved"`
		Offset          float64 `json:"offset"`
		MoveCount       int     `json:"moveCount"`
		ButtonsOneCount int     `json:"buttonsOneCount"`
		TrustedCount    int     `json:"trustedCount"`
		HoverButtons    []int   `json:"hoverButtons"`
	}

	// 1) Main-document slider drag.
	dragSlider(141)
	mainVal, err := rodSess.page.Context(ctx).Eval(`() => JSON.stringify(window.__slider)`)
	if err != nil {
		t.Fatal(err)
	}
	var mainRes sliderResult
	if err := json.Unmarshal([]byte(mainVal.Value.Str()), &mainRes); err != nil {
		t.Fatal(err)
	}
	if !mainRes.Solved || mainRes.Offset < 255 || mainRes.MoveCount < 6 || mainRes.ButtonsOneCount != mainRes.MoveCount || mainRes.TrustedCount != mainRes.MoveCount {
		t.Fatalf("main-document slider drag failed: %+v", mainRes)
	}

	// 2) Cross-origin iframe slider drag.
	dragSlider(321)
	time.Sleep(100 * time.Millisecond)
	iframeVal, err := rodSess.page.Context(ctx).Eval(`() => JSON.stringify(window.__iframeSlider)`)
	if err != nil {
		t.Fatal(err)
	}
	var iframeRes sliderResult
	if err := json.Unmarshal([]byte(iframeVal.Value.Str()), &iframeRes); err != nil {
		t.Fatalf("cross-origin iframe slider produced no state (%q): %v", iframeVal.Value.Str(), err)
	}
	if !iframeRes.Solved || iframeRes.Offset < 255 || iframeRes.MoveCount < 6 || iframeRes.ButtonsOneCount != iframeRes.MoveCount || iframeRes.TrustedCount != iframeRes.MoveCount {
		t.Fatalf("cross-origin iframe slider drag failed: %+v", iframeRes)
	}

	// 3) Duplicate mouse_down followed by single mouse_up leaves buttons === 0 on subsequent hover move.
	if err := takeover.Input(ctx, TakeoverInput{Type: "mouse_down", X: 100, Y: 50}); err != nil {
		t.Fatal(err)
	}
	if err := takeover.Input(ctx, TakeoverInput{Type: "mouse_down", X: 120, Y: 50}); err != nil {
		t.Fatal(err)
	}
	if err := takeover.Input(ctx, TakeoverInput{Type: "mouse_up", X: 140, Y: 50}); err != nil {
		t.Fatal(err)
	}
	if takeover.IsPointerDown() {
		t.Fatal("IsPointerDown remained true after single mouse_up")
	}
	if err := takeover.Input(ctx, TakeoverInput{Type: "move", X: 160, Y: 50}); err != nil {
		t.Fatal(err)
	}
	afterVal, err := rodSess.page.Context(ctx).Eval(`() => JSON.stringify(window.__slider)`)
	if err != nil {
		t.Fatal(err)
	}
	var afterRes sliderResult
	if err := json.Unmarshal([]byte(afterVal.Value.Str()), &afterRes); err != nil {
		t.Fatal(err)
	}
	if len(afterRes.HoverButtons) == 0 || afterRes.HoverButtons[len(afterRes.HoverButtons)-1] != 0 {
		t.Fatalf("expected hover mousemove after duplicate mouse_down + single mouse_up to have buttons=0, got %+v", afterRes.HoverButtons)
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

func TestTakeoverLoginClearedAcceptsTitlelessJSONAndRejectsBlankPages(t *testing.T) {
	goal := Goal{Kind: "waf", SessionOrigin: "https://account.example"}
	jsonPage := State{
		URL:            "https://account.example/api/status?u_atoken=tok&u_asig=sig",
		Ready:          true,
		PageObserved:   true,
		DocumentStatus: http.StatusOK,
	}
	candidate, samples, cleared := nextTakeoverLoginCandidate(jsonPage, "", `{"success":true}`, goal, "", 0)
	if cleared || samples != 1 || candidate == "" {
		t.Fatalf("first titleless JSON sample should be pending (samples=1): %q %d %v", candidate, samples, cleared)
	}
	candidate, samples, cleared = nextTakeoverLoginCandidate(jsonPage, "", `{"success":true}`, goal, candidate, samples)
	if !cleared || samples != 2 {
		t.Fatalf("second stable titleless JSON sample must confirm clearance: %q %d %v", candidate, samples, cleared)
	}

	// Blank HTTP 200 (both title and body empty) and empty-body HTML shells must remain rejected.
	for name, tc := range map[string]struct {
		state State
		title string
		body  string
	}{
		"blank title and body":     {state: State{URL: jsonPage.URL, Ready: true, PageObserved: false, DocumentStatus: 200}, title: "", body: ""},
		"whitespace body":          {state: State{URL: jsonPage.URL, Ready: true, PageObserved: true, DocumentStatus: 200}, title: "", body: "   \n\t  "},
		"title without body":       {state: State{URL: jsonPage.URL, Ready: true, PageObserved: true, DocumentStatus: 200}, title: "Loading...", body: ""},
		"not ready JSON":           {state: State{URL: jsonPage.URL, Ready: false, PageObserved: true, DocumentStatus: 200}, title: "", body: `{"success":true}`},
		"WAF interstitial on JSON": {state: State{URL: jsonPage.URL, Ready: true, PageObserved: false, DocumentStatus: 200, Challenge: true}, title: "", body: `{"success":true}`},
	} {
		if next, count, ok := nextTakeoverLoginCandidate(tc.state, tc.title, tc.body, goal, "", 0); ok || next != "" || count != 0 {
			t.Errorf("%s was falsely accepted: %q %d %v", name, next, count, ok)
		}
	}
}

func TestTakeoverLoginCleared401And403OnlyAllowedForSecurityChallengeGoals(t *testing.T) {
	for _, kind := range []string{"waf", "turnstile"} {
		goal := Goal{Kind: kind, SessionOrigin: "https://account.example"}
		for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
			apiState := State{
				URL:            "https://account.example/api/user/self",
				Ready:          true,
				PageObserved:   false,
				DocumentStatus: status,
			}
			c, n, cleared := nextTakeoverLoginCandidate(apiState, "", `{"message":"unauthorized"}`, goal, "", 0)
			if cleared || n != 1 {
				t.Fatalf("kind=%s status=%d first sample = (%q,%d,%v), want pending sample 1", kind, status, c, n, cleared)
			}
			c, n, cleared = nextTakeoverLoginCandidate(apiState, "", `{"message":"unauthorized"}`, goal, c, n)
			if !cleared || n != 2 {
				t.Fatalf("kind=%s status=%d second stable sample did not clear: (%q,%d,%v)", kind, status, c, n, cleared)
			}

			// Status transition must reset stability counter.
			okState := State{URL: apiState.URL, Ready: true, PageObserved: true, DocumentStatus: http.StatusOK}
			_, n2, cleared2 := nextTakeoverLoginCandidate(okState, "", `{"message":"unauthorized"}`, goal, c, 1)
			if cleared2 || n2 != 1 {
				t.Fatalf("status change %d->200 did not reset stability counter: n=%d cleared=%v", status, n2, cleared2)
			}
		}

		// WAF block page, auth form, auth route, not-ready, or cross-origin 401/403 must still be rejected.
		for name, bad := range map[string]State{
			"403 challenge":  {URL: "https://account.example/api/user/self", Ready: true, DocumentStatus: 403, Challenge: true},
			"401 login form": {URL: "https://account.example/api/user/self", Ready: true, DocumentStatus: 401, LoginRequired: true},
			"401 totp form":  {URL: "https://account.example/api/user/self", Ready: true, DocumentStatus: 401, TOTPRequired: true},
			"401 not ready":  {URL: "https://account.example/api/user/self", Ready: false, DocumentStatus: 401},
			"401 auth route": {URL: "https://account.example/login", Ready: true, DocumentStatus: 401},
			"401 foreign":    {URL: "https://other.example/api/user/self", Ready: true, DocumentStatus: 401},
		} {
			if next, count, ok := nextTakeoverLoginCandidate(bad, "", `{"error":"blocked"}`, goal, "", 0); ok || next != "" || count != 0 {
				t.Errorf("kind=%s %s was falsely accepted: %q %d %v", kind, name, next, count, ok)
			}
		}
	}

	// login / totp / oauth / browser_action / unset goals must NEVER accept 401 or 403.
	for _, kind := range []string{"login", "totp", "oauth", "browser_action", ""} {
		goal := Goal{Kind: kind, SessionOrigin: "https://account.example"}
		for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
			apiState := State{
				URL:            "https://account.example/api/user/self",
				Ready:          true,
				PageObserved:   false,
				DocumentStatus: status,
			}
			if next, count, ok := nextTakeoverLoginCandidate(apiState, "", `{"message":"unauthorized"}`, goal, "", 0); ok || next != "" || count != 0 {
				t.Errorf("kind=%q status=%d must reject 401/403: %q %d %v", kind, status, next, count, ok)
			}
		}
	}
}

func TestTakeoverEffectiveGoalAndOAuthCallbackClearance(t *testing.T) {
	// EffectiveGoal falls back to entry metadata, enables WAF 401/403 only for challenge-only entries,
	// and demotes WAF to login when entry.loginRequired is true.
	challengeOnly := &persistentTakeover{
		session: &rodSession{},
		entry: &persistentSession{
			options:   OpenOptions{Goal: Goal{SessionOrigin: "https://site.example"}},
			challenge: true,
		},
	}
	if got := challengeOnly.effectiveGoal(); got.Kind != "waf" || got.SessionOrigin != "https://site.example" {
		t.Fatalf("challenge-only effectiveGoal = %+v, want kind=waf origin=https://site.example", got)
	}

	loginBlocked := &persistentTakeover{
		session: &rodSession{goal: Goal{Kind: "waf", SessionOrigin: "https://site.example"}},
		entry: &persistentSession{
			options:       OpenOptions{Goal: Goal{Kind: "waf", SessionOrigin: "https://site.example"}},
			challenge:     true,
			loginRequired: true,
		},
	}
	if got := loginBlocked.effectiveGoal(); got.Kind != "login" {
		t.Fatalf("login-blocked effectiveGoal = %+v, want kind=login to block 401/403 clearance", got)
	}

	// OAuth takeover must NOT clear on github.com or invalid callbacks, and MUST clear on matched callback or app page.
	oauthGoal := Goal{
		Kind:          "oauth",
		SessionOrigin: "https://site.example",
		CallbackURL:   "https://site.example/oauth/github",
		OAuthState:    "st-expected",
	}
	for name, bad := range map[string]State{
		"github 2fa page":         {URL: "https://github.com/sessions/two-factor/app", Ready: true, PageObserved: true, DocumentStatus: 200},
		"github authorize page":   {URL: "https://github.com/login/oauth/authorize?client_id=1", Ready: true, PageObserved: true, DocumentStatus: 200},
		"callback error param":    {URL: "https://site.example/oauth/github?state=st-expected&error=access_denied", Ready: true, PageObserved: true, DocumentStatus: 200},
		"callback wrong state":    {URL: "https://site.example/oauth/github?state=wrong&code=abc", Ready: true, PageObserved: true, DocumentStatus: 200},
		"callback missing code":   {URL: "https://site.example/oauth/github?state=st-expected", Ready: true, PageObserved: true, DocumentStatus: 200},
		"callback unauthorized":   {URL: "https://site.example/oauth/github?state=st-expected&code=abc", Ready: true, PageObserved: false, DocumentStatus: 401},
	} {
		if next, count, ok := nextTakeoverLoginCandidate(bad, "OAuth", "ok", oauthGoal, "", 0); ok || next != "" || count != 0 {
			t.Errorf("oauth %s was falsely cleared: %q %d %v", name, next, count, ok)
		}
	}

	matchedCallback := State{
		URL:            "https://site.example/oauth/github?state=st-expected&code=valid-code",
		Ready:          true,
		PageObserved:   true,
		DocumentStatus: 200,
	}
	c, n, cleared := nextTakeoverLoginCandidate(matchedCallback, "", "ok", oauthGoal, "", 0)
	if cleared || n != 1 {
		t.Fatalf("first matched OAuth callback sample = (%q,%d,%v)", c, n, cleared)
	}
	if _, n, cleared = nextTakeoverLoginCandidate(matchedCallback, "", "ok", oauthGoal, c, n); !cleared || n != 2 {
		t.Fatalf("second stable matched OAuth callback did not clear: n=%d cleared=%v", n, cleared)
	}
}

func TestTakeoverLoginClearedRealChromiumJSONAnd401Endpoints(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("requires Chromium")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			http.SetCookie(w, &http.Cookie{Name: "acw_sc__v2", Value: "waf_passed", Path: "/"})
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"success":true,"data":{"version":"1.0"}}`)
		case "/api/user/self":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"success":false,"message":"unauthorized"}`)
		case "/blank":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, aliyunWAFPage)
		}
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	t.Run("titleless JSON 200 clears takeover and saves resident state", func(t *testing.T) {
		var savedCount atomic.Int32
		var savedMu sync.Mutex
		var lastSaved []byte
		manager := NewManager(Config{
			DataDir: t.TempDir(),
			Binary:  bin,
			SaveResidentState: func(accountID int64, state []byte) error {
				if accountID == 2 && len(state) > 0 {
					savedCount.Add(1)
					savedMu.Lock()
					lastSaved = append([]byte(nil), state...)
					savedMu.Unlock()
				}
				return nil
			},
		})
		defer manager.Close()
		opts := OpenOptions{
			AccountID:      2,
			ProfileKey:     "account:2",
			AllowedOrigins: []string{site.URL},
			Goal:           Goal{Kind: "waf", SessionOrigin: site.URL},
		}
		sess, err := manager.Open(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Navigate(ctx, site.URL+"/waf"); err != nil {
			t.Fatal(err)
		}
		if err := sess.(interface{ PromoteResident(State) error }).PromoteResident(State{URL: site.URL + "/waf", Challenge: true}); err != nil {
			t.Fatal(err)
		}
		if err := sess.Close(); err != nil {
			t.Fatal(err)
		}
		takeover, err := manager.AcquirePersistentTakeover(2)
		if err != nil {
			t.Fatal(err)
		}
		defer takeover.Close()
		pt := takeover.(*persistentTakeover)
		if err := pt.session.Navigate(ctx, site.URL+"/api/status?u_atoken=abc&u_asig=def"); err != nil {
			t.Fatal(err)
		}
		savedBeforeClear := savedCount.Load()
		cleared, err := takeover.LoginCleared(ctx)
		if err != nil || cleared {
			t.Fatalf("first JSON sample must not immediately clear: cleared=%v err=%v", cleared, err)
		}
		if savedCount.Load() != savedBeforeClear {
			t.Fatalf("first JSON sample must not persist cleared state: before=%d after=%d", savedBeforeClear, savedCount.Load())
		}
		cleared, err = takeover.LoginCleared(ctx)
		if err != nil || !cleared {
			t.Fatalf("second stable JSON sample must clear takeover: cleared=%v err=%v", cleared, err)
		}
		if savedCount.Load() != savedBeforeClear+1 {
			t.Fatalf("expected LoginCleared to invoke SaveResidentState once, before=%d after=%d", savedBeforeClear, savedCount.Load())
		}
		savedMu.Lock()
		savedPayload := string(lastSaved)
		savedMu.Unlock()
		if !strings.Contains(savedPayload, "waf_passed") {
			t.Fatalf("expected saved resident state to include WAF cookie, got %s", savedPayload)
		}
	})

	t.Run("non-challenge 401 API clears WAF takeover but not login takeover", func(t *testing.T) {
		for _, tc := range []struct {
			kind       string
			loginReq   bool
			wantClear  bool
			accountID  int64
		}{
			{kind: "waf", loginReq: false, wantClear: true, accountID: 3},
			{kind: "login", loginReq: true, wantClear: false, accountID: 4},
		} {
			manager := NewManager(Config{DataDir: t.TempDir(), Binary: bin})
			opts := OpenOptions{
				AccountID:      tc.accountID,
				ProfileKey:     fmt.Sprintf("account:%d", tc.accountID),
				AllowedOrigins: []string{site.URL},
				Goal:           Goal{Kind: tc.kind, SessionOrigin: site.URL},
			}
			sess, err := manager.Open(ctx, opts)
			if err != nil {
				manager.Close()
				t.Fatal(err)
			}
			if err := sess.Navigate(ctx, site.URL+"/api/user/self"); err != nil {
				sess.Close()
				manager.Close()
				t.Fatal(err)
			}
			if err := sess.(interface{ PromoteResident(State) error }).PromoteResident(State{
				URL:           site.URL + "/api/user/self",
				Challenge:     !tc.loginReq,
				LoginRequired: tc.loginReq,
			}); err != nil {
				sess.Close()
				manager.Close()
				t.Fatal(err)
			}
			_ = sess.Close()
			takeover, err := manager.AcquirePersistentTakeover(tc.accountID)
			if err != nil {
				manager.Close()
				t.Fatal(err)
			}
			_, err = takeover.LoginCleared(ctx)
			if err != nil {
				takeover.Close()
				manager.Close()
				t.Fatal(err)
			}
			cleared, err := takeover.LoginCleared(ctx)
			takeover.Close()
			manager.Close()
			if err != nil {
				t.Fatal(err)
			}
			if cleared != tc.wantClear {
				t.Fatalf("kind=%s 401 LoginCleared=%v, want %v", tc.kind, cleared, tc.wantClear)
			}
		}
	})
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
		DataDir: dataDir,
		ClearResidentState: func(accountID int64) error {
			// Must not deadlock when inspecting manager state while DB callback runs.
			_ = manager.PersistentStatuses()
			// Concurrent Open for the same account while resetting must be rejected.
			if _, err := manager.Open(context.Background(), persistentTestOptions(accountID)); err == nil {
				t.Errorf("concurrent Open succeeded while ResetPersistent was in progress")
			}
			if failClear {
				return errors.New("simulated db failure")
			}
			return nil
		},
	})
	defer manager.Close()
	options := persistentTestOptions(88)
	path, err := ProfilePath(dataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{alive: true}
	manager.persistent[path] = &persistentSession{session: underlying, options: options, profilePath: path, accountID: 88, lastActiveAt: time.Now()}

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

func TestResidentIdleTTLAutoReclaimsSavesStateAndRespectsActiveLease(t *testing.T) {
	savedCh := make(chan []byte, 4)
	closedCh := make(chan struct{}, 1)
	var manager *Manager
	manager = NewManager(Config{
		DataDir:         t.TempDir(),
		ResidentIdleTTL: 60 * time.Millisecond,
		SaveResidentState: func(accountID int64, state []byte) error {
			// Must NOT hold m.mu while saving runtime state.
			_ = manager.PersistentStatuses()
			savedCh <- append([]byte(nil), state...)
			return nil
		},
	})
	defer manager.Close()

	underlying := &callbackCloseTestSession{
		retainedTestSession: retainedTestSession{
			alive:    true,
			captured: []byte(`{"cookies":[{"name":"cf_clearance","value":"saved-before-ttl","domain":"site.test","path":"/"}]}`),
		},
		onClose: func() error {
			// Must NOT hold m.mu during Close().
			_ = manager.PersistentStatuses()
			select {
			case closedCh <- struct{}{}:
			default:
			}
			return nil
		},
	}
	manager.openSession = func(context.Context, OpenOptions) (Session, error) { return underlying, nil }

	// Open and promote a blocked session, keeping it leased longer than ResidentIdleTTL.
	session, err := manager.Open(context.Background(), persistentTestOptions(91))
	if err != nil {
		t.Fatal(err)
	}
	if err := session.(interface{ PromoteResident(State) error }).PromoteResident(State{LoginRequired: true}); err != nil {
		t.Fatal(err)
	}
	// While leased (active job or active manual takeover), reaper must NOT close it.
	time.Sleep(120 * time.Millisecond)
	select {
	case <-closedCh:
		t.Fatal("idle TTL reaper closed a leased resident session")
	default:
	}

	// Simulate manual takeover lease keeping the session protected too.
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	path, _ := ProfilePath(manager.config.DataDir, persistentTestOptions(91).ProfileKey)
	manager.mu.Lock()
	entry := manager.persistent[path]
	if entry != nil {
		entry.leased = true
		entry.lastActiveAt = time.Now()
	}
	manager.mu.Unlock()
	takeover := &persistentTakeover{entry: entry, manager: manager, path: path}
	takeover.touchActivity()
	time.Sleep(120 * time.Millisecond)
	select {
	case <-closedCh:
		t.Fatal("idle TTL reaper closed a resident session during manual takeover")
	default:
	}

	// Release takeover lease -> idle TTL should now save state and reclaim the browser.
	takeover.Close()
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("idle TTL reaper did not reclaim idle resident session")
	}
	select {
	case got := <-savedCh:
		if string(got) != string(underlying.captured) {
			t.Fatalf("saved runtime state mismatch: got %q want %q", got, underlying.captured)
		}
	case <-time.After(time.Second):
		t.Fatal("idle TTL reaper did not save runtime_state before closing")
	}
	if len(manager.PersistentStatuses()) != 0 {
		t.Fatalf("reclaimed resident still present in statuses: %+v", manager.PersistentStatuses())
	}
}

type callbackCloseTestSession struct {
	retainedTestSession
	onClose func() error
}

func (s *callbackCloseTestSession) Close() error {
	s.closed = true
	if s.onClose != nil {
		return s.onClose()
	}
	return nil
}

func TestEvictionCloseFailureBlocksNewBrowserLaunchUntilRecovered(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()

	var failClose atomic.Bool
	failClose.Store(true)
	resident1 := &callbackCloseTestSession{
		retainedTestSession: retainedTestSession{alive: true},
		onClose: func() error {
			if failClose.Load() {
				return errors.New("browser process did not exit after forced shutdown")
			}
			return nil
		},
	}
	openedSecond := 0
	second := &retainedTestSession{alive: true}
	manager.openSession = func(_ context.Context, options OpenOptions) (Session, error) {
		if options.AccountID == 201 {
			return resident1, nil
		}
		openedSecond++
		return second, nil
	}

	s1, err := manager.Open(context.Background(), persistentTestOptions(201))
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	// Evicting resident 201 fails -> Open for account 202 MUST fail and MUST NOT launch a second Chromium.
	if _, err := manager.Open(context.Background(), persistentTestOptions(202)); err == nil {
		t.Fatal("expected Open to fail when evicted resident process failed to exit")
	}
	if openedSecond != 0 {
		t.Fatalf("second browser launched despite failed eviction close: count=%d", openedSecond)
	}
	// Repeating Open while still stuck must remain blocked.
	if _, err := manager.Open(context.Background(), persistentTestOptions(202)); err == nil {
		t.Fatal("expected repeated Open to remain blocked while stuck process has not exited")
	}
	if openedSecond != 0 {
		t.Fatalf("second browser launched while unclosed session remained stuck: count=%d", openedSecond)
	}

	// Once the stuck process exits on retry, Open self-heals and launches account 202 cleanly.
	failClose.Store(false)
	s2, err := manager.Open(context.Background(), persistentTestOptions(202))
	if err != nil {
		t.Fatalf("expected Open to succeed after stuck process exited on retry: %v", err)
	}
	if openedSecond != 1 {
		t.Fatalf("expected exactly 1 launch of account 202 after recovery, got %d", openedSecond)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagedSessionCloseFailureBlocksSlotUntilRetrySucceeds(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()

	var failClose atomic.Bool
	failClose.Store(true)
	first := &callbackCloseTestSession{
		retainedTestSession: retainedTestSession{alive: true},
		onClose: func() error {
			if failClose.Load() {
				return errors.New("process group still alive")
			}
			return nil
		},
	}
	second := &retainedTestSession{alive: true}
	opens := 0
	manager.openSession = func(context.Context, OpenOptions) (Session, error) {
		opens++
		if opens == 1 {
			return first, nil
		}
		return second, nil
	}

	s1, err := manager.Open(context.Background(), persistentTestOptions(211))
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Close(); err == nil {
		t.Fatal("expected managedSession.Close() to propagate underlying close failure")
	}

	// Slot must stay strictly blocked for both the same and any other account until Close succeeds.
	if _, err := manager.Open(context.Background(), persistentTestOptions(211)); err == nil {
		t.Fatal("same-account Open succeeded while previous browser process was still alive")
	}
	if _, err := manager.Open(context.Background(), persistentTestOptions(212)); err == nil {
		t.Fatal("other-account Open succeeded while previous browser process was still alive")
	}
	if opens != 1 {
		t.Fatalf("no new browser should have been launched while stuck, got opens=%d", opens)
	}

	// Once process exits, retryUnclosedSessions clears the slot and Open succeeds.
	failClose.Store(false)
	s2, err := manager.Open(context.Background(), persistentTestOptions(212))
	if err != nil {
		t.Fatalf("Open failed after stuck session exited: %v", err)
	}
	if opens != 2 {
		t.Fatalf("expected 2 total opens after recovery, got %d", opens)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenLaunchTimeoutAndCancelAbortsCleanlyAndReleasesSlot(t *testing.T) {
	manager := NewManager(Config{
		DataDir:       t.TempDir(),
		LaunchTimeout: 60 * time.Millisecond,
	})
	defer manager.Close()

	var blockLaunch atomic.Bool
	blockLaunch.Store(true)
	var observedLaunchCtx context.Context
	manager.openSession = func(ctx context.Context, _ OpenOptions) (Session, error) {
		observedLaunchCtx = ctx
		if blockLaunch.Load() {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &retainedTestSession{alive: true}, nil
	}

	// 1) LaunchTimeout aborts stalled launch and releases residentPending slot.
	if _, err := manager.Open(context.Background(), persistentTestOptions(221)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on stalled launch, got %v", err)
	}

	// 2) Upstream ctx cancellation aborts promptly before LaunchTimeout and releases slot.
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(15 * time.Millisecond)
		cancel()
	}()
	if _, err := manager.Open(cancelCtx, persistentTestOptions(221)); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected Canceled on canceled upstream ctx, got %v", err)
	}

	// 3) Slot is completely free for a subsequent normal launch.
	blockLaunch.Store(false)
	reqCtx, reqCancel := context.WithCancel(context.Background())
	session, err := manager.Open(reqCtx, persistentTestOptions(221))
	if err != nil {
		t.Fatalf("subsequent Open failed after aborted launches: %v", err)
	}
	if observedLaunchCtx == nil || observedLaunchCtx.Err() == nil {
		t.Fatal("expected launchCtx passed to openSession to be canceled once Open finishes")
	}
	// Canceling caller ctx after Open returns must not close the active session.
	reqCancel()
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
}

type trackingResumeSession struct {
	retainedTestSession
	navigatedURL string
	onClose      func()
}

func (s *trackingResumeSession) Navigate(_ context.Context, rawURL string) error {
	s.navigatedURL = rawURL
	return nil
}

func (s *trackingResumeSession) Observe(_ context.Context, _ Goal) (State, error) {
	return State{URL: s.navigatedURL, Challenge: true, PageObserved: true, Ready: true}, nil
}

func (s *trackingResumeSession) Close() error {
	if !s.closed {
		s.closed = true
		if s.onClose != nil {
			s.onClose()
		}
	}
	return nil
}

func TestDormantTakeoverSurvivesEvictionAndIdleTTLAndResumesOnDemand(t *testing.T) {
	var nowMu sync.Mutex
	currentNow := time.Date(2026, 4, 26, 5, 25, 0, 0, time.UTC)
	manager := NewManager(Config{
		DataDir:         t.TempDir(),
		ResidentIdleTTL: 15 * time.Minute,
	})
	defer manager.Close()
	manager.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return currentNow
	}

	var liveCount atomic.Int32
	var maxLive atomic.Int32
	var lastSession *trackingResumeSession
	manager.openSession = func(_ context.Context, _ OpenOptions) (Session, error) {
		n := liveCount.Add(1)
		for {
			prev := maxLive.Load()
			if n <= prev || maxLive.CompareAndSwap(prev, n) {
				break
			}
		}
		sess := &trackingResumeSession{
			retainedTestSession: retainedTestSession{alive: true},
			onClose:             func() { liveCount.Add(-1) },
		}
		lastSession = sess
		return sess, nil
	}

	opts8 := OpenOptions{
		AccountID:      8,
		ProfileKey:     "account:8",
		AllowedOrigins: []string{"https://openminds.test"},
	}
	opts9 := OpenOptions{
		AccountID:      9,
		ProfileKey:     "account:9",
		AllowedOrigins: []string{"https://omniai.test"},
	}

	// 1) Account 8 hits Turnstile challenge and promotes as resident.
	s8, err := manager.Open(context.Background(), opts8)
	if err != nil {
		t.Fatal(err)
	}
	if err := s8.(interface{ PromoteResident(State) error }).PromoteResident(State{
		URL:       "https://openminds.test/login",
		Challenge: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s8.Close(); err != nil {
		t.Fatal(err)
	}
	if len(manager.PersistentStatuses()) != 1 || len(manager.DormantTakeovers()) != 0 {
		t.Fatalf("expected 1 live and 0 dormant after promote, got live=%+v dormant=%+v", manager.PersistentStatuses(), manager.DormantTakeovers())
	}

	// 2) Account 9 runs 3s later and evicts account 8 under maxResidentBrowsers=1.
	s9, err := manager.Open(context.Background(), opts9)
	if err != nil {
		t.Fatal(err)
	}
	if err := s9.Close(); err != nil {
		t.Fatal(err)
	}
	if len(manager.PersistentStatuses()) != 0 {
		t.Fatalf("expected 0 live sessions after account 9 finished, got %+v", manager.PersistentStatuses())
	}
	dormant := manager.DormantTakeovers()
	if len(dormant) != 1 || dormant[0].AccountID != 8 || !dormant[0].Resumable || dormant[0].State != "dormant" || dormant[0].Reason != "evicted" || !dormant[0].Challenge || dormant[0].TargetURL != "https://openminds.test/login" {
		t.Fatalf("expected account 8 dormant evicted takeover, got %+v", dormant)
	}

	// 3) User initiates takeover: ResumeTakeover launches account 8 on demand,
	//    navigates to its remembered TargetURL, and promotes as idle live resident.
	if err := manager.ResumeTakeover(context.Background(), opts8, nil, "", false, false); err != nil {
		t.Fatalf("ResumeTakeover failed: %v", err)
	}
	if lastSession == nil || lastSession.navigatedURL != "https://openminds.test/login" {
		t.Fatalf("expected ResumeTakeover to navigate to saved TargetURL, got %+v", lastSession)
	}
	live := manager.PersistentStatuses()
	if len(live) != 1 || live[0].AccountID != 8 || !live[0].Resident || !live[0].Alive || live[0].Active || !live[0].Challenge {
		t.Fatalf("expected resumed idle live resident for account 8, got %+v", live)
	}
	if len(manager.DormantTakeovers()) != 0 {
		t.Fatalf("resumed account should no longer be dormant, got %+v", manager.DormantTakeovers())
	}

	// 4) Idle TTL reclaims account 8 -> remains visible as dormant (idle_reclaimed).
	nowMu.Lock()
	currentNow = currentNow.Add(16 * time.Minute)
	nowMu.Unlock()
	manager.reapIdleResidents()
	if len(manager.PersistentStatuses()) != 0 {
		t.Fatalf("expected 0 live sessions after idle TTL reclaim, got %+v", manager.PersistentStatuses())
	}
	dormant = manager.DormantTakeovers()
	if len(dormant) != 1 || dormant[0].AccountID != 8 || dormant[0].Reason != "idle_reclaimed" || !dormant[0].Resumable {
		t.Fatalf("expected idle_reclaimed dormant takeover for account 8, got %+v", dormant)
	}

	// 5) Unblocked check-in completion clears dormant entry.
	s8Done, err := manager.Open(context.Background(), opts8)
	if err != nil {
		t.Fatal(err)
	}
	if err := s8Done.Close(); err != nil {
		t.Fatal(err)
	}
	if len(manager.DormantTakeovers()) != 0 {
		t.Fatalf("expected dormant takeover cleared after unblocked completion, got %+v", manager.DormantTakeovers())
	}
	if maxLive.Load() > 1 {
		t.Fatalf("strict single-Chromium cap violated: maxLive=%d", maxLive.Load())
	}
}

func TestDormantTakeoverPreservesGoalKindAndSessionOriginOnResume(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	defer manager.Close()

	var openedOptions []OpenOptions
	manager.openSession = func(_ context.Context, opts OpenOptions) (Session, error) {
		openedOptions = append(openedOptions, opts)
		return &trackingResumeSession{
			retainedTestSession: retainedTestSession{alive: true},
		}, nil
	}

	opts2 := OpenOptions{
		AccountID:      2,
		ProfileKey:     "account:2",
		AllowedOrigins: []string{"https://site.test", "https://github.com"},
		Goal:           Goal{Kind: "oauth", SessionOrigin: "https://site.test"},
	}
	opts9 := OpenOptions{
		AccountID:      9,
		ProfileKey:     "account:9",
		AllowedOrigins: []string{"https://other.test"},
	}

	// Account 2 blocks on GitHub 2FA (oauth goal, loginRequired=true) and is evicted by account 9.
	s2, err := manager.Open(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.(interface{ PromoteResident(State) error }).PromoteResident(State{
		URL:          "https://github.com/sessions/two-factor/app",
		TOTPRequired: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	s9, err := manager.Open(context.Background(), opts9)
	if err != nil {
		t.Fatal(err)
	}
	if err := s9.Close(); err != nil {
		t.Fatal(err)
	}

	// BuildTakeoverSpec defaults to Kind="waf", but ResumeTakeover must restore saved Goal.Kind="oauth"
	// and SessionOrigin="https://site.test" from dormant state.
	fallbackOpts := OpenOptions{
		AccountID:      2,
		ProfileKey:     "account:2",
		AllowedOrigins: []string{"https://site.test", "https://github.com"},
		Goal:           Goal{Kind: "waf", SessionOrigin: "https://site.test"},
	}
	if err := manager.ResumeTakeover(context.Background(), fallbackOpts, nil, "", false, false); err != nil {
		t.Fatalf("ResumeTakeover failed: %v", err)
	}
	lastOpened := openedOptions[len(openedOptions)-1]
	if lastOpened.Goal.Kind != "oauth" || lastOpened.Goal.SessionOrigin != "https://site.test" {
		t.Fatalf("ResumeTakeover lost dormant goal context: got %+v, want kind=oauth origin=https://site.test", lastOpened.Goal)
	}
}
