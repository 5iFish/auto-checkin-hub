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

func TestPersistentStatusDoesNotReportDeadSessionAsResident(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir(), PersistentAccountIDs: []int64{8}})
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
