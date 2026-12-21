package browser

import (
	"context"
	"testing"
)

type retainedTestSession struct {
	Session
	closed bool
	alive  bool
}

func (s *retainedTestSession) Close() error { s.closed = true; return nil }
func (s *retainedTestSession) Alive() bool  { return s.alive }

func TestPersistentLeaseReusesSessionWithoutClosingIt(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), PersistentAccountIDs: []int64{8}})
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
	manager := NewManager(Config{DataDir: t.TempDir(), PersistentAccountIDs: []int64{8}})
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
	manager := NewManager(Config{DataDir: t.TempDir(), Binary: "missing-chromium", PersistentAccountIDs: []int64{8}})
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
	manager := NewManager(Config{DataDir: t.TempDir(), PersistentAccountIDs: []int64{8}})
	options := OpenOptions{AccountID: 8, ProfileKey: "account:8", AllowedOrigins: []string{"https://site.test"}}
	path, err := ProfilePath(manager.config.DataDir, options.ProfileKey)
	if err != nil {
		t.Fatal(err)
	}
	underlying := &retainedTestSession{}
	manager.persistent[path] = &persistentSession{session: underlying, options: options, accountID: 8}
	rebuilt := &retainedTestSession{alive: true}
	manager.openPersistent = func(context.Context, OpenOptions) (Session, error) { return rebuilt, nil }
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

func TestPersistentSessionIsOptIn(t *testing.T) {
	manager := NewManager(Config{PersistentAccountIDs: []int64{8, 10}})
	if !manager.persistentEnabled(8) || !manager.persistentEnabled(10) {
		t.Fatal("configured accounts are not persistent")
	}
	if manager.persistentEnabled(9) {
		t.Fatal("unconfigured account became persistent")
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
