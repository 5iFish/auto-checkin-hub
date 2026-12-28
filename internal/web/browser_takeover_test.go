package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/gorilla/websocket"
)

type takeoverManagerStub struct {
	configured bool
	takeover   browser.Takeover
}

func (m takeoverManagerStub) PersistentStatuses() []browser.PersistentStatus {
	if !m.configured {
		return nil
	}
	return []browser.PersistentStatus{{AccountID: 8, Configured: true, Resident: true, Alive: true, LoginRequired: true}}
}
func (m takeoverManagerStub) ResetPersistent(int64) error        { return nil }
func (m takeoverManagerStub) PersistentConfigured(id int64) bool { return id == 8 && m.configured }
func (m takeoverManagerStub) AcquirePersistentTakeover(int64) (browser.Takeover, error) {
	if m.takeover != nil {
		return m.takeover, nil
	}
	return nil, errors.New("not ready")
}

type immediateTakeover struct{ closed atomic.Bool }

type streamingTakeover struct {
	inputs            chan browser.TakeoverInput
	closed            chan struct{}
	closeOnce         sync.Once
	cleared           atomic.Bool
	pointerDown       atomic.Bool
	loginClearedCalls atomic.Int32
	screenshotCalls   atomic.Int32
	screenshotDelayNs atomic.Int64
	onScreenshotStart func()
	onInput           func(context.Context, browser.TakeoverInput)
}

func newStreamingTakeover() *streamingTakeover {
	return &streamingTakeover{inputs: make(chan browser.TakeoverInput, 32), closed: make(chan struct{})}
}

func (t *streamingTakeover) Screenshot(ctx context.Context) ([]byte, error) {
	t.screenshotCalls.Add(1)
	if t.onScreenshotStart != nil {
		t.onScreenshotStart()
	}
	if delay := time.Duration(t.screenshotDelayNs.Load()); delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return []byte("frame"), nil
}

func (t *streamingTakeover) Input(ctx context.Context, input browser.TakeoverInput) error {
	if t.onInput != nil {
		t.onInput(ctx, input)
	}
	switch input.Type {
	case "mouse_down":
		t.pointerDown.Store(true)
	case "mouse_up":
		t.pointerDown.Store(false)
	}
	select {
	case t.inputs <- input:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *streamingTakeover) LoginCleared(context.Context) (bool, error) {
	t.loginClearedCalls.Add(1)
	return t.cleared.Load(), nil
}

func (t *streamingTakeover) IsPointerDown() bool {
	return t.pointerDown.Load()
}

func (t *streamingTakeover) Close() {
	t.closeOnce.Do(func() { close(t.closed) })
}

func (t *immediateTakeover) Screenshot(context.Context) ([]byte, error)         { return nil, nil }
func (t *immediateTakeover) Input(context.Context, browser.TakeoverInput) error { return nil }
func (t *immediateTakeover) LoginCleared(context.Context) (bool, error)         { return true, nil }
func (t *immediateTakeover) IsPointerDown() bool                                { return false }
func (t *immediateTakeover) Close()                                             { t.closed.Store(true) }

func takeoverHandler(t *testing.T, manager takeoverManagerStub) http.Handler {
	t.Helper()
	authenticator, err := auth.New(auth.Config{AdminToken: "takeover-admin", SessionKey: bytes.Repeat([]byte{3}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return NewWithBrowserSessions(config.Default(), nil, authenticator, nil, nil, manager)
}

func openTakeoverWebSocket(t *testing.T, server *httptest.Server) *websocket.Conn {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/browser/sessions/8/ticket", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer takeover-admin")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var issued browserTakeoverTicketResponse
	if err := json.NewDecoder(response.Body).Decode(&issued); err != nil || response.StatusCode != http.StatusCreated {
		t.Fatalf("ticket creation failed: status=%d err=%v", response.StatusCode, err)
	}
	streamURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/browser/sessions/8/stream?ticket=" + issued.Ticket
	connection, _, err := websocket.DefaultDialer.Dial(streamURL, http.Header{"Origin": []string{server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	return connection
}

func TestTakeoverTicketRequiresAdminAndIsSingleUse(t *testing.T) {
	handler := takeoverHandler(t, takeoverManagerStub{configured: true})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/browser/sessions/8/ticket", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("ticket endpoint auth status = %d", response.Code)
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/browser/sessions/8/ticket", nil)
	request.Header.Set("Authorization", "Bearer takeover-admin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("ticket creation status = %d: %s", response.Code, response.Body.String())
	}
	var issued browserTakeoverTicketResponse
	if err := json.Unmarshal(response.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	if issued.Ticket == "" || time.Until(issued.ExpiresAt) <= 0 || time.Until(issued.ExpiresAt) > browserTakeoverTicketTTL {
		t.Fatalf("ticket expiry is not short-lived: %+v", issued)
	}
}

func TestTakeoverTicketConsumeAndOriginValidation(t *testing.T) {
	s := &Server{takeoverTickets: map[string]takeoverTicket{"one": {accountID: 8, expiresAt: time.Now().Add(time.Second)}, "expired": {accountID: 8, expiresAt: time.Now().Add(-time.Second)}}}
	if !s.consumeBrowserTakeoverTicket(8, "one") || s.consumeBrowserTakeoverTicket(8, "one") {
		t.Fatal("takeover ticket was not single use")
	}
	if s.consumeBrowserTakeoverTicket(8, "expired") || s.consumeBrowserTakeoverTicket(9, "missing") {
		t.Fatal("expired or absent ticket was accepted")
	}
	for _, origin := range []string{"http://admin.test", "https://admin.test:8080"} {
		if !validTakeoverOrigin(origin, strings.TrimPrefix(strings.TrimPrefix(origin, "http://"), "https://")) {
			t.Errorf("matching origin rejected: %s", origin)
		}
	}
	for _, origin := range []string{"https://evil.test", "null", "https://admin.test.evil", "https://user@admin.test", "https://admin.test/path"} {
		if validTakeoverOrigin(origin, "admin.test") {
			t.Errorf("unsafe origin accepted: %s", origin)
		}
	}
}

func TestTakeoverStreamValidatesOriginAndConsumesTicket(t *testing.T) {
	handler := takeoverHandler(t, takeoverManagerStub{configured: true})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/browser/sessions/8/ticket", nil)
	request.Header.Set("Authorization", "Bearer takeover-admin")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var issued browserTakeoverTicketResponse
	if err := json.Unmarshal(response.Body.Bytes(), &issued); err != nil || issued.Ticket == "" {
		t.Fatalf("ticket response invalid: %v %s", err, response.Body.String())
	}
	path := "/api/v1/browser/sessions/8/stream?ticket=" + issued.Ticket
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Origin", "https://evil.test")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("foreign Origin was accepted: %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Host = "admin.test"
	request.Header.Set("Origin", "https://admin.test")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("valid ticket did not reach session availability check: %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, path, nil)
	request.Host = "admin.test"
	request.Header.Set("Origin", "https://admin.test")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("used ticket was accepted again: %d", response.Code)
	}
}

func TestTakeoverStreamReleasesLeaseBeforeAuthenticatedMessage(t *testing.T) {
	takeover := &immediateTakeover{}
	server := httptest.NewServer(takeoverHandler(t, takeoverManagerStub{configured: true, takeover: takeover}))
	defer server.Close()

	response, err := http.Post(server.URL+"/api/v1/browser/sessions/8/ticket", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated ticket status = %d", response.StatusCode)
	}
	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/browser/sessions/8/ticket", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer takeover-admin")
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var issued browserTakeoverTicketResponse
	if err := json.NewDecoder(response.Body).Decode(&issued); err != nil || response.StatusCode != http.StatusCreated {
		t.Fatalf("ticket creation failed: status=%d err=%v", response.StatusCode, err)
	}
	streamURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/browser/sessions/8/stream?ticket=" + issued.Ticket
	header := http.Header{"Origin": []string{server.URL}}
	connection, _, err := websocket.DefaultDialer.Dial(streamURL, header)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	var message map[string]string
	if err := connection.ReadJSON(&message); err != nil {
		t.Fatal(err)
	}
	if message["type"] != "authenticated" {
		t.Fatalf("unexpected takeover message: %+v", message)
	}
	if !takeover.closed.Load() {
		t.Fatal("authenticated was sent before the persistent-session lease was released")
	}
}

func TestTakeoverStreamSendsFramesPastReadTimeout(t *testing.T) {
	takeover := newStreamingTakeover()
	server := httptest.NewServer(takeoverHandler(t, takeoverManagerStub{configured: true, takeover: takeover}))
	defer server.Close()
	connection := openTakeoverWebSocket(t, server)
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(4 * time.Second))
	for frameCount := 0; frameCount < 4; frameCount++ {
		messageType, payload, err := connection.ReadMessage()
		if err != nil {
			t.Fatalf("read frame %d: %v", frameCount+1, err)
		}
		if messageType != websocket.BinaryMessage || string(payload) != "frame" {
			t.Fatalf("unexpected frame %d: type=%d payload=%q", frameCount+1, messageType, payload)
		}
	}
}

func TestTakeoverStreamProcessesTextInput(t *testing.T) {
	takeover := newStreamingTakeover()
	server := httptest.NewServer(takeoverHandler(t, takeoverManagerStub{configured: true, takeover: takeover}))
	defer server.Close()
	connection := openTakeoverWebSocket(t, server)
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	if messageType, _, err := connection.ReadMessage(); err != nil || messageType != websocket.BinaryMessage {
		t.Fatalf("initial frame failed: type=%d err=%v", messageType, err)
	}
	input := browser.TakeoverInput{Type: "text", Text: "check-in"}
	if err := connection.WriteJSON(input); err != nil {
		t.Fatal(err)
	}
	select {
	case received := <-takeover.inputs:
		if received != input {
			t.Fatalf("input mismatch: got %+v, want %+v", received, input)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("text input did not reach Takeover.Input")
	}
}

func TestTakeoverStreamAuthenticatedMessageClosesLease(t *testing.T) {
	takeover := newStreamingTakeover()
	server := httptest.NewServer(takeoverHandler(t, takeoverManagerStub{configured: true, takeover: takeover}))
	defer server.Close()
	connection := openTakeoverWebSocket(t, server)
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(3 * time.Second))
	if messageType, _, err := connection.ReadMessage(); err != nil || messageType != websocket.BinaryMessage {
		t.Fatalf("initial frame failed: type=%d err=%v", messageType, err)
	}
	takeover.cleared.Store(true)
	messageType, payload, err := connection.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var message map[string]string
	if messageType != websocket.TextMessage || json.Unmarshal(payload, &message) != nil || message["type"] != "authenticated" {
		t.Fatalf("unexpected authenticated message: type=%d payload=%q", messageType, payload)
	}
	select {
	case <-takeover.closed:
	default:
		t.Fatal("authenticated was sent before the persistent-session lease was released")
	}
	if _, _, err := connection.ReadMessage(); err == nil {
		t.Fatal("connection remained open after authentication")
	}
}

func TestTakeoverStreamClientDisconnectReleasesLease(t *testing.T) {
	takeover := newStreamingTakeover()
	server := httptest.NewServer(takeoverHandler(t, takeoverManagerStub{configured: true, takeover: takeover}))
	defer server.Close()
	connection := openTakeoverWebSocket(t, server)
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	if messageType, _, err := connection.ReadMessage(); err != nil || messageType != websocket.BinaryMessage {
		t.Fatalf("initial frame failed: type=%d err=%v", messageType, err)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-takeover.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not release the lease after client disconnect")
	}
}

type dormantAwareTakeoverManagerStub struct {
	mu       sync.Mutex
	live     []browser.PersistentStatus
	dormant  []browser.PersistentStatus
	takeover browser.Takeover
}

func (m *dormantAwareTakeoverManagerStub) PersistentStatuses() []browser.PersistentStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]browser.PersistentStatus(nil), m.live...)
}

func (m *dormantAwareTakeoverManagerStub) DormantTakeovers() []browser.PersistentStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]browser.PersistentStatus(nil), m.dormant...)
}

func (m *dormantAwareTakeoverManagerStub) ResetPersistent(int64) error { return nil }

func (m *dormantAwareTakeoverManagerStub) PersistentConfigured(id int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.live {
		if st.AccountID == id {
			return true
		}
	}
	return false
}

func (m *dormantAwareTakeoverManagerStub) AcquirePersistentTakeover(id int64) (browser.Takeover, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.live {
		if st.AccountID == id && st.Resident && st.Alive && !st.Active {
			if m.takeover != nil {
				return m.takeover, nil
			}
		}
	}
	return nil, errors.New("not live")
}

func TestDormantTakeoverSessionListedAndResumedOnTicketAndSlotReleased(t *testing.T) {
	authenticator, err := auth.New(auth.Config{AdminToken: "takeover-admin", SessionKey: bytes.Repeat([]byte{4}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	takeover := &immediateTakeover{}
	mgr := &dormantAwareTakeoverManagerStub{
		dormant: []browser.PersistentStatus{{
			AccountID:  8,
			Profile:    "prof-8",
			Configured: true,
			Resident:   false,
			Alive:      false,
			Observed:   true,
			Challenge:  true,
			Resumable:  true,
			State:      "dormant",
			Reason:     "evicted",
			TargetURL:  "https://openminds.test/login",
		}},
		takeover: takeover,
	}

	var prepareCalls atomic.Int32
	var gotPreferredURL string
	var slotHeld atomic.Bool
	var slotAcquireCalls atomic.Int32
	var slotReleaseCalls atomic.Int32

	handler := NewWithOptions(
		config.Default(), nil, authenticator, nil, nil, mgr, nil,
		WithTakeoverPreparer(func(_ context.Context, accountID int64, preferredURL string) error {
			if !slotHeld.Load() {
				t.Error("prepareTakeover ran without holding browser slot")
			}
			prepareCalls.Add(1)
			gotPreferredURL = preferredURL
			mgr.mu.Lock()
			mgr.dormant = nil
			mgr.live = []browser.PersistentStatus{{
				AccountID:  accountID,
				Profile:    "prof-8",
				Configured: true,
				Resident:   true,
				Alive:      true,
				Observed:   true,
				Challenge:  true,
				State:      "live",
			}}
			mgr.mu.Unlock()
			return nil
		}),
		WithBrowserSlotAcquirer(func(_ context.Context) (func(), error) {
			if !slotHeld.CompareAndSwap(false, true) {
				return nil, errors.New("slot busy")
			}
			slotAcquireCalls.Add(1)
			return func() {
				slotReleaseCalls.Add(1)
				slotHeld.Store(false)
			}, nil
		}),
	)
	server := httptest.NewServer(handler)
	defer server.Close()

	// 1) GET /api/v1/browser/sessions exposes evicted dormant takeover instead of empty [].
	listReq, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/browser/sessions", nil)
	if err != nil {
		t.Fatal(err)
	}
	listReq.Header.Set("Authorization", "Bearer takeover-admin")
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	var sessions []browser.PersistentStatus
	if err := json.NewDecoder(listResp.Body).Decode(&sessions); err != nil {
		t.Fatal(err)
	}
	listResp.Body.Close()
	if len(sessions) != 1 || sessions[0].AccountID != 8 || !sessions[0].Resumable || sessions[0].State != "dormant" || sessions[0].Reason != "evicted" {
		t.Fatalf("expected dormant takeover entry in /api/v1/browser/sessions, got %+v", sessions)
	}

	// 2) POST /ticket launches dormant session on demand (acquiring + releasing browser slot).
	ticketReq, err := http.NewRequest(http.MethodPost, server.URL+"/api/v1/browser/sessions/8/ticket", nil)
	if err != nil {
		t.Fatal(err)
	}
	ticketReq.Header.Set("Authorization", "Bearer takeover-admin")
	ticketResp, err := http.DefaultClient.Do(ticketReq)
	if err != nil {
		t.Fatal(err)
	}
	var issued browserTakeoverTicketResponse
	if err := json.NewDecoder(ticketResp.Body).Decode(&issued); err != nil || ticketResp.StatusCode != http.StatusCreated {
		t.Fatalf("dormant ticket creation failed: status=%d err=%v", ticketResp.StatusCode, err)
	}
	ticketResp.Body.Close()
	if prepareCalls.Load() != 1 || gotPreferredURL != "https://openminds.test/login" {
		t.Fatalf("unexpected prepareTakeover call: count=%d url=%q", prepareCalls.Load(), gotPreferredURL)
	}
	if slotHeld.Load() {
		t.Fatal("browser slot was not released after POST /ticket on-demand prepare")
	}

	// 3) Connect WebSocket stream -> acquires slot and releases BOTH lease and slot before authenticated.
	streamURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/browser/sessions/8/stream?ticket=" + issued.Ticket
	conn, _, err := websocket.DefaultDialer.Dial(streamURL, http.Header{"Origin": []string{server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg map[string]string
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatal(err)
	}
	if msg["type"] != "authenticated" {
		t.Fatalf("expected authenticated message, got %+v", msg)
	}
	if !takeover.closed.Load() || slotHeld.Load() {
		t.Fatalf("expected takeover lease and browser slot released before authenticated (closed=%t slotHeld=%t)", takeover.closed.Load(), slotHeld.Load())
	}
	if slotAcquireCalls.Load() != 2 || slotReleaseCalls.Load() != 2 {
		t.Fatalf("slot acquire/release mismatch: acquire=%d release=%d", slotAcquireCalls.Load(), slotReleaseCalls.Load())
	}
}

func TestCoalesceTakeoverInboundMergesAdjacentMovesWithoutDroppingCriticalInputs(t *testing.T) {
	mustJSON := func(v any) browserTakeoverInbound {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return browserTakeoverInbound{messageType: websocket.TextMessage, payload: data}
	}
	batch := []browserTakeoverInbound{
		mustJSON(browser.TakeoverInput{Type: "mouse_down", X: 100, Y: 200}),
		mustJSON(browser.TakeoverInput{Type: "move", X: 120, Y: 200}),
		mustJSON(browser.TakeoverInput{Type: "move", X: 180, Y: 200}),
		mustJSON(browser.TakeoverInput{Type: "move", X: 260, Y: 200}),
		mustJSON(browser.TakeoverInput{Type: "mouse_up", X: 260, Y: 200}),
		mustJSON(browser.TakeoverInput{Type: "move", X: 300, Y: 210}),
		mustJSON(browser.TakeoverInput{Type: "move", X: 320, Y: 210}),
		mustJSON(browser.TakeoverInput{Type: "click", X: 320, Y: 210}),
		mustJSON(browser.TakeoverInput{Type: "wheel", DeltaY: 50}),
		mustJSON(browser.TakeoverInput{Type: "key", Key: "Enter"}),
		mustJSON(browser.TakeoverInput{Type: "text", Text: "ok"}),
	}
	got := coalesceTakeoverInbound(batch)
	want := []browser.TakeoverInput{
		{Type: "mouse_down", X: 100, Y: 200},
		{Type: "move", X: 260, Y: 200},
		{Type: "mouse_up", X: 260, Y: 200},
		{Type: "move", X: 320, Y: 210},
		{Type: "click", X: 320, Y: 210},
		{Type: "wheel", DeltaY: 50},
		{Type: "key", Key: "Enter"},
		{Type: "text", Text: "ok"},
	}
	if len(got) != len(want) {
		t.Fatalf("coalesced len = %d, want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if !got[i].isInput || got[i].input != want[i] {
			t.Fatalf("item[%d] = %+v, want %+v", i, got[i].input, want[i])
		}
	}
}

func TestTakeoverStreamPrioritizesInputDuringSlowScreenshotCoalescesMovesAndSkipsLoginClearedWhileDragging(t *testing.T) {
	takeover := newStreamingTakeover()
	secondFrameStarted := make(chan struct{}, 1)
	var screenshotNum atomic.Int32
	takeover.onScreenshotStart = func() {
		if screenshotNum.Add(1) == 2 {
			select {
			case secondFrameStarted <- struct{}{}:
			default:
			}
		}
	}

	// Gate mouse_down briefly so subsequent moves + mouse_up queue up in inbound and coalesce cleanly.
	releaseGate := make(chan struct{})
	mouseDownStarted := make(chan struct{}, 1)
	takeover.onInput = func(_ context.Context, input browser.TakeoverInput) {
		if input.Type == "mouse_down" {
			select {
			case mouseDownStarted <- struct{}{}:
			default:
			}
			<-releaseGate
		}
	}

	server := httptest.NewServer(takeoverHandler(t, takeoverManagerStub{configured: true, takeover: takeover}))
	defer server.Close()
	conn := openTakeoverWebSocket(t, server)
	defer conn.Close()

	// Read initial frame cleanly (fast), then enable slow screenshots (350ms).
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if msgType, _, err := conn.ReadMessage(); err != nil || msgType != websocket.BinaryMessage {
		t.Fatalf("initial frame failed: type=%d err=%v", msgType, err)
	}
	takeover.screenshotDelayNs.Store(int64(350 * time.Millisecond))

	// Wait until the 2nd (slow) screenshot starts, then verify inputs arrive immediately without waiting 350ms.
	select {
	case <-secondFrameStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow screenshot to start")
	}

	started := time.Now()
	if err := conn.WriteJSON(browser.TakeoverInput{Type: "mouse_down", X: 511, Y: 450}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-mouseDownStarted:
	case <-time.After(200 * time.Millisecond):
		t.Fatalf("mouse_down was blocked by slow screenshot (elapsed=%v)", time.Since(started))
	}

	// Queue several back-to-back moves + mouse_up while mouse_down is paused, then release.
	for _, ev := range []browser.TakeoverInput{
		{Type: "move", X: 560, Y: 450},
		{Type: "move", X: 620, Y: 450},
		{Type: "move", X: 700, Y: 450},
		{Type: "move", X: 769, Y: 450},
	} {
		if err := conn.WriteJSON(ev); err != nil {
			t.Fatal(err)
		}
	}
	// Give reader goroutine a brief moment to buffer all moves in inbound.
	time.Sleep(30 * time.Millisecond)
	close(releaseGate)

	// Drain mouse_down and verify coalesced move reaches x=769 while pointer is STILL down.
	gotDown := <-takeover.inputs
	if gotDown.Type != "mouse_down" || gotDown.X != 511 {
		t.Fatalf("expected mouse_down first, got %+v", gotDown)
	}
	var gotMoves []browser.TakeoverInput
	deadline := time.After(2 * time.Second)
	for len(gotMoves) == 0 || gotMoves[len(gotMoves)-1].X != 769 {
		select {
		case ev := <-takeover.inputs:
			gotMoves = append(gotMoves, ev)
		case <-deadline:
			t.Fatalf("did not receive final move x=769, got %+v", gotMoves)
		}
	}
	if len(gotMoves) >= 4 {
		t.Fatalf("expected backlogged adjacent moves to coalesce, got %d moves: %+v", len(gotMoves), gotMoves)
	}

	// While pointer is down: speed up screenshot, verify multiple drag frames arrive faster than 750ms
	// and LoginCleared is NOT invoked while dragging.
	takeover.screenshotDelayNs.Store(0)
	// Drain the slow in-flight 2nd frame first.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if msgType, _, err := conn.ReadMessage(); err != nil || msgType != websocket.BinaryMessage {
		t.Fatalf("2nd frame failed: type=%d err=%v", msgType, err)
	}
	loginBeforeDrag := takeover.loginClearedCalls.Load()
	dragFramesStart := time.Now()
	for i := 0; i < 2; i++ {
		_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		if msgType, _, err := conn.ReadMessage(); err != nil || msgType != websocket.BinaryMessage {
			t.Fatalf("drag frame %d failed: type=%d err=%v", i+1, msgType, err)
		}
	}
	if elapsed := time.Since(dragFramesStart); elapsed >= 700*time.Millisecond {
		t.Fatalf("expected drag frame interval (~200ms) to deliver 2 frames well under 700ms, took %v", elapsed)
	}
	if gotLogin := takeover.loginClearedCalls.Load(); gotLogin != loginBeforeDrag {
		t.Fatalf("LoginCleared was called during active drag: before=%d after=%d", loginBeforeDrag, gotLogin)
	}

	// Release pointer -> mouse_up delivered and LoginCleared resumes.
	if err := conn.WriteJSON(browser.TakeoverInput{Type: "mouse_up", X: 769, Y: 450}); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-takeover.inputs:
		if ev.Type != "mouse_up" || ev.X != 769 {
			t.Fatalf("expected mouse_up at 769, got %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mouse_up")
	}
}
