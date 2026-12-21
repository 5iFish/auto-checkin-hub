package browser

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

type TakeoverInput struct {
	Type      string  `json:"type"`
	X         float64 `json:"x,omitempty"`
	Y         float64 `json:"y,omitempty"`
	DeltaX    float64 `json:"delta_x,omitempty"`
	DeltaY    float64 `json:"delta_y,omitempty"`
	Modifiers uint    `json:"modifiers,omitempty"`
	Key       string  `json:"key,omitempty"`
	Text      string  `json:"text,omitempty"`
}

type Takeover interface {
	Screenshot(context.Context) ([]byte, error)
	Input(context.Context, TakeoverInput) error
	LoginCleared(context.Context) (bool, error)
	Close()
}

type persistentTakeover struct {
	session *rodSession
	entry   *persistentSession
	manager *Manager
	path    string
	once    sync.Once
}

func (m *Manager) AcquirePersistentTakeover(accountID int64) (Takeover, error) {
	if !m.persistentEnabled(accountID) {
		return nil, errors.New("账号未启用持久化浏览器")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for path, entry := range m.persistent {
		if entry.accountID != accountID {
			continue
		}
		if entry.leased {
			return nil, errors.New("账号浏览器正在执行签到")
		}
		if !entry.loginRequired && !entry.challenge {
			return nil, errors.New("账号当前没有已观测到的登录或验证阻塞")
		}
		session, ok := entry.session.(*rodSession)
		if !ok || !isSessionAlive(entry.session) {
			return nil, errors.New("账号浏览器会话不可用")
		}
		entry.leased = true
		return &persistentTakeover{session: session, entry: entry, manager: m, path: path}, nil
	}
	return nil, errors.New("账号持久浏览器尚未启动")
}

func (m *Manager) PersistentConfigured(accountID int64) bool { return m.persistentEnabled(accountID) }

func (t *persistentTakeover) Screenshot(ctx context.Context) ([]byte, error) {
	t.session.opMu.Lock()
	defer t.session.opMu.Unlock()
	quality := 55
	return t.session.page.Context(ctx).Screenshot(false, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatJpeg, Quality: &quality})
}

func (t *persistentTakeover) Input(ctx context.Context, event TakeoverInput) error {
	if err := validateTakeoverInput(event); err != nil {
		return err
	}
	t.session.opMu.Lock()
	defer t.session.opMu.Unlock()
	page := t.session.page.Context(ctx)
	switch event.Type {
	case "move":
		return page.Mouse.MoveTo(proto.Point{X: event.X, Y: event.Y})
	case "click":
		if err := page.Mouse.MoveTo(proto.Point{X: event.X, Y: event.Y}); err != nil {
			return err
		}
		return page.Mouse.Click(proto.InputMouseButtonLeft, 1)
	case "wheel":
		return page.Mouse.Scroll(event.DeltaX, event.DeltaY, 1)
	case "text":
		return (proto.InputInsertText{Text: event.Text}).Call(page)
	case "key":
		return dispatchTakeoverKey(page, event.Key, event.Modifiers)
	default:
		return errors.New("unsupported takeover input")
	}
}

func validateTakeoverInput(event TakeoverInput) error {
	if event.X < 0 || event.X > 1280 || event.Y < 0 || event.Y > 900 || event.DeltaX < -1200 || event.DeltaX > 1200 || event.DeltaY < -1200 || event.DeltaY > 1200 || event.Modifiers > 15 || len(event.Text) > 2048 {
		return errors.New("takeover input is outside allowed bounds")
	}
	switch event.Type {
	case "move", "click", "wheel":
		return nil
	case "text":
		if event.Text == "" {
			return errors.New("takeover text is empty")
		}
		return nil
	case "key":
		if allowedTakeoverKey(event.Key) && event.Modifiers <= 15 {
			return nil
		}
		return errors.New("unsupported takeover key")
	default:
		return errors.New("unsupported takeover input")
	}
}

func dispatchTakeoverKey(page *rod.Page, key string, modifiers uint) error {
	if !allowedTakeoverKey(key) {
		return errors.New("unsupported takeover key")
	}
	err := (proto.InputDispatchKeyEvent{Type: proto.InputDispatchKeyEventTypeKeyDown, Key: key, Modifiers: int(modifiers)}).Call(page)
	if err != nil {
		return err
	}
	return (proto.InputDispatchKeyEvent{Type: proto.InputDispatchKeyEventTypeKeyUp, Key: key, Modifiers: int(modifiers)}).Call(page)
}

func allowedTakeoverKey(key string) bool {
	switch strings.ToLower(key) {
	case "enter", "tab", "escape", "backspace", "delete", "arrowleft", "arrowright", "arrowup", "arrowdown", "home", "end", "pageup", "pagedown", "space":
		return true
	default:
		return len(key) == 1 && key >= " "
	}
}

func (t *persistentTakeover) LoginCleared(ctx context.Context) (bool, error) {
	state, err := t.session.Observe(ctx, t.session.goal)
	if err != nil {
		return false, err
	}
	t.manager.mu.Lock()
	if t.manager.persistent[t.path] == t.entry {
		t.entry.observed = true
		t.entry.loginRequired = state.LoginRequired || state.TOTPRequired
		t.entry.challenge = state.Challenge
	}
	t.manager.mu.Unlock()
	return !state.LoginRequired && !state.TOTPRequired && !state.Challenge, nil
}

func (t *persistentTakeover) Close() {
	t.once.Do(func() {
		t.manager.mu.Lock()
		if t.manager.persistent[t.path] == t.entry {
			t.entry.leased = false
		}
		t.manager.mu.Unlock()
	})
}
