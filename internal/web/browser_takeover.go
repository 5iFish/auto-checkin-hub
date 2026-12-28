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
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/account"
	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/gorilla/websocket"
)

const browserTakeoverTicketTTL = 30 * time.Second

const browserTakeoverFrameInterval = 750 * time.Millisecond

const browserTakeoverDragFrameInterval = 200 * time.Millisecond

const browserTakeoverInboundCapacity = 128

const browserTakeoverSlotWaitTimeout = 10 * time.Second

const browserTakeoverPrepareTimeout = 60 * time.Second

type browserTakeoverInbound struct {
	messageType int
	payload     []byte
}

type parsedTakeoverInbound struct {
	raw     browserTakeoverInbound
	input   browser.TakeoverInput
	isInput bool
}

func coalesceTakeoverInbound(batch []browserTakeoverInbound) []parsedTakeoverInbound {
	out := make([]parsedTakeoverInbound, 0, len(batch))
	for _, msg := range batch {
		item := parsedTakeoverInbound{raw: msg}
		if msg.messageType == websocket.TextMessage {
			var input browser.TakeoverInput
			if err := json.Unmarshal(msg.payload, &input); err == nil {
				item.input = input
				item.isInput = true
				if input.Type == "move" && len(out) > 0 && out[len(out)-1].isInput && out[len(out)-1].input.Type == "move" {
					out[len(out)-1] = item
					continue
				}
			}
		}
		out = append(out, item)
	}
	return out
}

func drainTakeoverInbound(first browserTakeoverInbound, inbound <-chan browserTakeoverInbound) []browserTakeoverInbound {
	batch := make([]browserTakeoverInbound, 0, 8)
	batch = append(batch, first)
	for {
		select {
		case msg := <-inbound:
			batch = append(batch, msg)
		default:
			return batch
		}
	}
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
	if err != nil {
		writeError(w, http.StatusNotFound, "persistent browser account not found")
		return
	}
	liveBlocked := false
	liveBusy := false
	liveFound := false
	for _, status := range s.browserSessions.PersistentStatuses() {
		if status.AccountID != id {
			continue
		}
		liveFound = true
		if status.Active {
			liveBusy = true
		}
		if status.Resident && status.Alive && !status.Active && (status.LoginRequired || status.Challenge) {
			liveBlocked = true
			break
		}
	}
	if !liveBlocked {
		var resumable *browser.PersistentStatus
		for _, status := range s.mergedBrowserSessions(r.Context()) {
			if status.AccountID == id && status.Resumable && !status.Active && (status.LoginRequired || status.Challenge) {
				copyStatus := status
				resumable = &copyStatus
				break
			}
		}
		if resumable == nil {
			if !liveFound && !s.browserSessions.PersistentConfigured(id) {
				writeError(w, http.StatusNotFound, "persistent browser account not found")
				return
			}
			if liveBusy {
				writeError(w, http.StatusConflict, "browser session is currently busy")
				return
			}
			writeError(w, http.StatusConflict, "no resident login or verification challenge is available")
			return
		}
		if s.prepareTakeover == nil {
			writeError(w, http.StatusConflict, "on-demand browser takeover launch is unavailable")
			return
		}
		var releaseSlot func()
		if s.acquireBrowserSlot != nil {
			slotCtx, slotCancel := context.WithTimeout(r.Context(), browserTakeoverSlotWaitTimeout)
			rel, slotErr := s.acquireBrowserSlot(slotCtx)
			slotCancel()
			if slotErr != nil {
				writeError(w, http.StatusConflict, "当前有其他账号正在运行浏览器，请稍后再试")
				return
			}
			releaseSlot = rel
		}
		prepareCtx, prepareCancel := context.WithTimeout(r.Context(), browserTakeoverPrepareTimeout)
		prepareErr := s.prepareTakeover(prepareCtx, id, resumable.TargetURL)
		prepareCancel()
		if releaseSlot != nil {
			releaseSlot()
		}
		if prepareErr != nil {
			writeError(w, http.StatusConflict, "按需启动人工接管浏览器失败："+prepareErr.Error())
			return
		}
		for _, status := range s.browserSessions.PersistentStatuses() {
			if status.AccountID == id && status.Resident && status.Alive && !status.Active && (status.LoginRequired || status.Challenge) {
				liveBlocked = true
				break
			}
		}
		if !liveBlocked {
			writeError(w, http.StatusConflict, "no resident login or verification challenge is available")
			return
		}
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
	var releaseSlotOnce func()
	if s.acquireBrowserSlot != nil {
		slotCtx, slotCancel := context.WithTimeout(r.Context(), browserTakeoverSlotWaitTimeout)
		rel, slotErr := s.acquireBrowserSlot(slotCtx)
		slotCancel()
		if slotErr != nil {
			writeError(w, http.StatusConflict, "browser slot is currently occupied by another task")
			return
		}
		var releaseOnce sync.Once
		releaseSlotOnce = func() {
			releaseOnce.Do(rel)
		}
		defer releaseSlotOnce()
	}
	takeover, err := s.browserSessions.AcquirePersistentTakeover(id)
	if err != nil && s.prepareTakeover != nil {
		// If another job evicted the resident in the brief window between /ticket
		// and /stream, re-launch it on demand while we hold the global browser slot.
		prepareCtx, prepareCancel := context.WithTimeout(r.Context(), browserTakeoverPrepareTimeout)
		prepareErr := s.prepareTakeover(prepareCtx, id, "")
		prepareCancel()
		if prepareErr == nil {
			takeover, err = s.browserSessions.AcquirePersistentTakeover(id)
		}
	}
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
	var writeMu sync.Mutex
	var streamClosed bool
	writeJSON := func(message map[string]string) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if streamClosed {
			return netErrClosed
		}
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		if message["type"] == "authenticated" || message["type"] == "stream_error" {
			streamClosed = true
		}
		return conn.WriteJSON(message)
	}
	writeFrameBytes := func(image []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if streamClosed {
			return netErrClosed
		}
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		return conn.WriteMessage(websocket.BinaryMessage, image)
	}
	writeFrame := func() (bool, error) {
		if !takeover.IsPointerDown() {
			cleared, stateErr := takeover.LoginCleared(ctx)
			if stateErr == nil && cleared {
				takeover.Close()
				if releaseSlotOnce != nil {
					releaseSlotOnce()
				}
				return true, writeJSON(map[string]string{"type": "authenticated"})
			}
		}
		image, imageErr := takeover.Screenshot(ctx)
		if imageErr != nil || len(image) > 2<<20 {
			if ctx.Err() != nil {
				return true, ctx.Err()
			}
			return true, writeJSON(map[string]string{"type": "stream_error", "message": "browser frame unavailable"})
		}
		return false, writeFrameBytes(image)
	}
	if done, frameErr := writeFrame(); done || frameErr != nil {
		cancel()
		_ = conn.Close()
		return
	}

	inbound := make(chan browserTakeoverInbound, browserTakeoverInboundCapacity)
	dragWake := make(chan struct{}, 1)
	readerDone := make(chan struct{})
	frameDone := make(chan struct{})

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

	go func() {
		defer close(frameDone)
		currentInterval := func() time.Duration {
			if takeover.IsPointerDown() {
				return browserTakeoverDragFrameInterval
			}
			return browserTakeoverFrameInterval
		}
		timer := time.NewTimer(currentInterval())
		defer timer.Stop()
		lastFrameAt := time.Now()
		resetTimer := func(d time.Duration) {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if d < 0 {
				d = 0
			}
			timer.Reset(d)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-dragWake:
				if takeover.IsPointerDown() {
					remaining := browserTakeoverDragFrameInterval - time.Since(lastFrameAt)
					resetTimer(remaining)
				}
			case <-timer.C:
				if len(inbound) > 0 && time.Since(lastFrameAt) < browserTakeoverDragFrameInterval*2 {
					// Yield briefly when input events are waiting so input dispatch keeps priority,
					// while bounding frame deferral so visual feedback never starves.
					resetTimer(10 * time.Millisecond)
					continue
				}
				done, frameErr := writeFrame()
				lastFrameAt = time.Now()
				if done || frameErr != nil {
					cancel()
					return
				}
				resetTimer(currentInterval())
			}
		}
	}()

	defer func() {
		cancel()
		writeMu.Lock()
		streamClosed = true
		writeMu.Unlock()
		_ = conn.Close()
		<-readerDone
		<-frameDone
	}()

	notifyDrag := func() {
		select {
		case dragWake <- struct{}{}:
		default:
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case first := <-inbound:
			batch := coalesceTakeoverInbound(drainTakeoverInbound(first, inbound))
			for _, item := range batch {
				if ctx.Err() != nil {
					return
				}
				if item.raw.messageType != websocket.TextMessage {
					if err := writeJSON(map[string]string{"type": "input_error", "message": "text input messages required"}); err != nil {
						return
					}
					continue
				}
				if !item.isInput {
					if err := writeJSON(map[string]string{"type": "input_error", "message": "invalid input"}); err != nil {
						return
					}
					continue
				}
				wasDown := takeover.IsPointerDown()
				if err := takeover.Input(ctx, item.input); err != nil {
					if ctx.Err() != nil {
						return
					}
					if err := writeJSON(map[string]string{"type": "input_error", "message": "input rejected"}); err != nil {
						return
					}
					continue
				}
				if !wasDown && takeover.IsPointerDown() {
					notifyDrag()
				}
			}
		}
	}
}

var netErrClosed = errors.New("takeover stream closed")
