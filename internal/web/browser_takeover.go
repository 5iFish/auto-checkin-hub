package web

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/gorilla/websocket"
)

const browserTakeoverTicketTTL = 30 * time.Second

const browserTakeoverFrameInterval = 750 * time.Millisecond

type browserTakeoverInbound struct {
	messageType int
	payload     []byte
}

type browserTakeoverTicketResponse struct {
	Ticket    string    `json:"ticket"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) createBrowserTakeoverTicket(w http.ResponseWriter, r *http.Request) {
	if s.browserSessions == nil {
		writeError(w, http.StatusServiceUnavailable, "persistent browser sessions are unavailable")
		return
	}
	id, err := account.ParseID(r.PathValue("id"))
	if err != nil || !s.browserSessions.PersistentConfigured(id) {
		writeError(w, http.StatusNotFound, "persistent browser account not found")
		return
	}
	blocked := false
	for _, status := range s.browserSessions.PersistentStatuses() {
		if status.AccountID == id && status.Resident && status.Alive && !status.Active && (status.LoginRequired || status.Challenge) {
			blocked = true
			break
		}
	}
	if !blocked {
		writeError(w, http.StatusConflict, "no resident login or verification challenge is available")
		return
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create takeover ticket")
		return
	}
	ticket := base64.RawURLEncoding.EncodeToString(raw[:])
	expiresAt := time.Now().Add(browserTakeoverTicketTTL)
	s.takeoverMu.Lock()
	for key, current := range s.takeoverTickets {
		if time.Now().After(current.expiresAt) {
			delete(s.takeoverTickets, key)
		}
	}
	s.takeoverTickets[ticket] = takeoverTicket{accountID: id, expiresAt: expiresAt}
	s.takeoverMu.Unlock()
	writeJSON(w, http.StatusCreated, browserTakeoverTicketResponse{Ticket: ticket, ExpiresAt: expiresAt})
}

func (s *Server) consumeBrowserTakeoverTicket(accountID int64, token string) bool {
	s.takeoverMu.Lock()
	defer s.takeoverMu.Unlock()
	ticket, ok := s.takeoverTickets[token]
	delete(s.takeoverTickets, token)
	return ok && ticket.accountID == accountID && time.Now().Before(ticket.expiresAt)
}

func validTakeoverOrigin(raw, host string) bool {
	parsed, err := urlParseOrigin(raw)
	return err == nil && strings.EqualFold(parsed.Host, host) && parsed.User == nil
}

func urlParseOrigin(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("invalid origin")
	}
	return parsed, nil
}

func (s *Server) browserTakeoverStream(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 || s.browserSessions == nil {
		writeError(w, http.StatusNotFound, "persistent browser account not found")
		return
	}
	origin := r.Header.Get("Origin")
	if !validTakeoverOrigin(origin, r.Host) {
		writeError(w, http.StatusForbidden, "invalid takeover origin")
		return
	}
	if !s.consumeBrowserTakeoverTicket(id, r.URL.Query().Get("ticket")) {
		writeError(w, http.StatusUnauthorized, "invalid or expired takeover ticket")
		return
	}
	takeover, err := s.browserSessions.AcquirePersistentTakeover(id)
	if err != nil {
		writeError(w, http.StatusConflict, "persistent browser session is not available for takeover")
		return
	}
	defer takeover.Close()
	upgrader := websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin: func(request *http.Request) bool {
			return validTakeoverOrigin(request.Header.Get("Origin"), request.Host)
		},
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(4096)
	ctx, cancel := context.WithCancel(r.Context())
	inbound := make(chan browserTakeoverInbound)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			messageType, payload, readErr := conn.ReadMessage()
			if readErr != nil {
				cancel()
				return
			}
			select {
			case inbound <- browserTakeoverInbound{messageType: messageType, payload: payload}:
			case <-ctx.Done():
				return
			}
		}
	}()
	defer func() {
		cancel()
		_ = conn.Close()
		<-readerDone
	}()
	writeJSON := func(message map[string]string) error {
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		return conn.WriteJSON(message)
	}
	writeFrame := func() (bool, error) {
		cleared, stateErr := takeover.LoginCleared(ctx)
		if stateErr == nil && cleared {
			takeover.Close()
			return true, writeJSON(map[string]string{"type": "authenticated"})
		}
		image, imageErr := takeover.Screenshot(ctx)
		if imageErr != nil || len(image) > 2<<20 {
			return true, writeJSON(map[string]string{"type": "stream_error", "message": "browser frame unavailable"})
		}
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return true, err
		}
		return false, conn.WriteMessage(websocket.BinaryMessage, image)
	}
	if done, frameErr := writeFrame(); done || frameErr != nil {
		return
	}
	ticker := time.NewTicker(browserTakeoverFrameInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if done, frameErr := writeFrame(); done || frameErr != nil {
				return
			}
		case message := <-inbound:
			if message.messageType != websocket.TextMessage {
				if err := writeJSON(map[string]string{"type": "input_error", "message": "text input messages required"}); err != nil {
					return
				}
				continue
			}
			var input browser.TakeoverInput
			if err := json.Unmarshal(message.payload, &input); err != nil {
				if err := writeJSON(map[string]string{"type": "input_error", "message": "invalid input"}); err != nil {
					return
				}
				continue
			}
			if err := takeover.Input(ctx, input); err != nil {
				if err := writeJSON(map[string]string{"type": "input_error", "message": "input rejected"}); err != nil {
					return
				}
			}
		}
	}
}
