package browser

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/go-rod/rod/lib/proto"
)

type retainedTestSession struct {
	Session
	closed   bool
	alive    bool
	restored []byte
}

func (s *retainedTestSession) Close() error { s.closed = true; return nil }
func (s *retainedTestSession) Alive() bool  { return s.alive }
func (s *retainedTestSession) RestoreResidentState(state []byte) error {
	s.restored = append([]byte(nil), state...)
	return nil
}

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
	manager.openPersistent = func(context.Context, OpenOptions) (Session, error) { return underlying, nil }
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
	manager.openPersistent = func(context.Context, OpenOptions) (Session, error) { return rebuilt, nil }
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
	var resident bool
	manager := NewManager(Config{DataDir: t.TempDir(), AutoResidentAccountIDs: []int64{43}, PersistResident: func(_ int64, enabled bool) error {
		resident = enabled
		return nil
	}})
	if err := manager.ResetPersistent(43); err != nil {
		t.Fatal(err)
	}
	if resident || manager.PersistentConfigured(43) {
		t.Fatal("explicit reset did not clear the automatic resident marker")
	}
}

func TestSharedPoolReusesProcessIsolatesProxyAndClosesWhenIdle(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	starts, stops := 0, 0
	var received []OpenOptions
	manager.poolFactory = func() (*sharedBrowserPool, error) {
		starts++
		return &sharedBrowserPool{sessions: map[Session]bool{}, stop: func() { stops++ }}, nil
	}
	manager.poolOpen = func(_ context.Context, options OpenOptions, _ *sharedBrowserPool) (Session, error) {
		received = append(received, options)
		return &retainedTestSession{alive: true}, nil
	}
	first, err := manager.Open(context.Background(), OpenOptions{AccountID: 51, ProfileKey: "account:51", AllowedOrigins: []string{"https://one.test"}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Open(context.Background(), OpenOptions{AccountID: 52, ProfileKey: "account:52", Proxy: &Proxy{URL: "http://proxy.test:8123"}, AllowedOrigins: []string{"https://two.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if starts != 1 || len(received) != 2 || received[0].Proxy != nil || received[1].Proxy == nil || received[1].Proxy.URL != "http://proxy.test:8123" {
		t.Fatalf("pool or context proxy bindings are wrong: starts=%d options=%+v", starts, received)
	}
	if err := first.Close(); err != nil || stops != 0 {
		t.Fatalf("pool closed while another job owned a context: err=%v stops=%d", err, stops)
	}
	if err := second.Close(); err != nil || stops != 1 {
		t.Fatalf("idle shared pool was not closed: err=%v stops=%d", err, stops)
	}
	if manager.PersistentConfigured(51) || manager.PersistentConfigured(52) {
		t.Fatal("ordinary non-blocked sessions were promoted")
	}
}

func TestBlockedSharedSessionPinsProcessAndLeavesFreshPoolForOrdinaryJobs(t *testing.T) {
	manager := NewManager(Config{DataDir: t.TempDir()})
	starts, stops := 0, 0
	manager.poolFactory = func() (*sharedBrowserPool, error) {
		starts++
		return &sharedBrowserPool{sessions: map[Session]bool{}, stop: func() { stops++ }}, nil
	}
	manager.poolOpen = func(_ context.Context, _ OpenOptions, _ *sharedBrowserPool) (Session, error) {
		return &retainedTestSession{alive: true}, nil
	}
	options := OpenOptions{AccountID: 61, ProfileKey: "account:61", AllowedOrigins: []string{"https://site.test"}}
	blocked, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	other, err := manager.Open(context.Background(), OpenOptions{AccountID: 62, ProfileKey: "account:62", AllowedOrigins: []string{"https://other.test"}})
	if err != nil {
		t.Fatal(err)
	}
	blockedUnderlying := blocked.(*managedSession).Session.(*retainedTestSession)
	otherUnderlying := other.(*managedSession).Session.(*retainedTestSession)
	if err := blocked.(interface{ PromoteResident(State) error }).PromoteResident(State{Challenge: true}); err != nil {
		t.Fatal(err)
	}
	if blockedUnderlying.closed || !otherUnderlying.closed || stops != 0 {
		t.Fatalf("pin did not preserve only the blocked session: blocked_closed=%t other_closed=%t stopped=%d", blockedUnderlying.closed, otherUnderlying.closed, stops)
	}
	if err := blocked.Close(); err != nil || blockedUnderlying.closed {
		t.Fatalf("job release closed the pinned session: err=%v closed=%t", err, blockedUnderlying.closed)
	}
	ordinary, err := manager.Open(context.Background(), OpenOptions{AccountID: 63, ProfileKey: "account:63", AllowedOrigins: []string{"https://next.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if starts != 2 || ordinary.(*managedSession).pool == nil || ordinary.(*managedSession).pool == blocked.(*managedSession).pool {
		t.Fatal("ordinary job did not receive a fresh shared pool after pinning")
	}
	if err := ordinary.Close(); err != nil || stops != 1 {
		t.Fatalf("fresh shared pool did not close when idle: err=%v stops=%d", err, stops)
	}
	resident, err := manager.Open(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if resident.(*persistentLease).Session != blockedUnderlying {
		t.Fatal("resident account did not reuse its pinned session")
	}
	_ = resident.Close()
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
