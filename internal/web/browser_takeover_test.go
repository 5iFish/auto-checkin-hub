package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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
