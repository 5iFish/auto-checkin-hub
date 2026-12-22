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
	inputs    chan browser.TakeoverInput
	closed    chan struct{}
	closeOnce sync.Once
	cleared   atomic.Bool
}

func newStreamingTakeover() *streamingTakeover {
	return &streamingTakeover{inputs: make(chan browser.TakeoverInput, 4), closed: make(chan struct{})}
}

func (t *streamingTakeover) Screenshot(context.Context) ([]byte, error) {
	return []byte("frame"), nil
}

func (t *streamingTakeover) Input(ctx context.Context, input browser.TakeoverInput) error {
	select {
	case t.inputs <- input:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *streamingTakeover) LoginCleared(context.Context) (bool, error) {
	return t.cleared.Load(), nil
}

func (t *streamingTakeover) Close() {
	t.closeOnce.Do(func() { close(t.closed) })
}

func (t *immediateTakeover) Screenshot(context.Context) ([]byte, error)         { return nil, nil }
func (t *immediateTakeover) Input(context.Context, browser.TakeoverInput) error { return nil }
func (t *immediateTakeover) LoginCleared(context.Context) (bool, error)         { return true, nil }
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
