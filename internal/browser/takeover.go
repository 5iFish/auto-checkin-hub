package browser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/input"
	"github.com/go-rod/rod/lib/proto"
)

const takeoverCloseReleaseTimeout = 2 * time.Second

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
	IsPointerDown() bool
	Close()
}

type takeoverMouseState struct {
	down   bool
	hasPos bool
	x      float64
	y      float64
}

type mouseEventDispatcher func(proto.InputDispatchMouseEvent) error

type persistentTakeover struct {
	session        *rodSession
	entry          *persistentSession
	manager        *Manager
	path           string
	once           sync.Once
	loginCandidate string
	loginSamples   int
	mouse          takeoverMouseState
	pointerDown    atomic.Bool
	dispatchMouse  func(context.Context, proto.InputDispatchMouseEvent) error
	closeTimeout   time.Duration
}

func intPtr(v int) *int {
	return &v
}

func (m *Manager) AcquirePersistentTakeover(accountID int64) (Takeover, error) {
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
		entry.lastActiveAt = m.currentTime()
		return &persistentTakeover{session: session, entry: entry, manager: m, path: path}, nil
	}
	return nil, errors.New("账号持久浏览器尚未启动")
}

func (m *Manager) PersistentConfigured(accountID int64) bool { return m.persistentEnabled(accountID) }

func (t *persistentTakeover) touchActivity() {
	if t.manager == nil || t.entry == nil {
		return
	}
	t.manager.mu.Lock()
	if t.manager.persistent[t.path] == t.entry {
		t.entry.lastActiveAt = t.manager.currentTime()
	}
	t.manager.mu.Unlock()
}

func (t *persistentTakeover) Screenshot(ctx context.Context) ([]byte, error) {
	t.touchActivity()
	t.session.opMu.Lock()
	defer t.session.opMu.Unlock()
	quality := 55
	return t.session.page.Context(ctx).Screenshot(false, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatJpeg, Quality: &quality})
}

func (t *persistentTakeover) IsPointerDown() bool {
	return t.pointerDown.Load()
}

func (t *persistentTakeover) mouseDispatcher(ctx context.Context, page *rod.Page) mouseEventDispatcher {
	if t.dispatchMouse != nil {
		return func(ev proto.InputDispatchMouseEvent) error {
			return t.dispatchMouse(ctx, ev)
		}
	}
	return func(ev proto.InputDispatchMouseEvent) error {
		return ev.Call(page)
	}
}

func (t *persistentTakeover) Input(ctx context.Context, event TakeoverInput) error {
	if err := validateTakeoverInput(event); err != nil {
		return err
	}
	t.touchActivity()
	if t.session != nil {
		t.session.opMu.Lock()
		defer t.session.opMu.Unlock()
	}
	var page *rod.Page
	if t.session != nil && t.session.page != nil {
		page = t.session.page.Context(ctx)
	}
	switch event.Type {
	case "move", "mouse_down", "mouse_up", "click", "wheel":
		if page == nil && t.dispatchMouse == nil {
			return errors.New("takeover browser page is unavailable")
		}
		err := dispatchTakeoverMouseInput(t.mouseDispatcher(ctx, page), &t.mouse, event)
		t.pointerDown.Store(t.mouse.down)
		return err
	case "text":
		if page == nil {
			return errors.New("takeover browser page is unavailable")
		}
		return (proto.InputInsertText{Text: event.Text}).Call(page)
	case "key":
		if page == nil {
			return errors.New("takeover browser page is unavailable")
		}
		return dispatchTakeoverKey(page, event.Key, event.Modifiers)
	default:
		return errors.New("unsupported takeover input")
	}
}

func validateTakeoverInput(event TakeoverInput) error {
	if math.IsNaN(event.X) || math.IsNaN(event.Y) || math.IsNaN(event.DeltaX) || math.IsNaN(event.DeltaY) || event.X < 0 || event.X > 1280 || event.Y < 0 || event.Y > 900 || event.DeltaX < -1200 || event.DeltaX > 1200 || event.DeltaY < -1200 || event.DeltaY > 1200 || event.Modifiers > 15 || len(event.Text) > 2048 {
		return errors.New("takeover input is outside allowed bounds")
	}
	switch event.Type {
	case "move", "click", "wheel", "mouse_down", "mouse_up":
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

func dispatchTakeoverMouseInput(dispatch mouseEventDispatcher, state *takeoverMouseState, event TakeoverInput) error {
	switch event.Type {
	case "move":
		button := proto.InputMouseButtonNone
		buttons := 0
		if state.down {
			button = proto.InputMouseButtonLeft
			buttons = 1
		}
		if err := dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMouseMoved,
			X:           event.X,
			Y:           event.Y,
			Button:      button,
			Buttons:     intPtr(buttons),
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		}); err != nil {
			return err
		}
		state.x, state.y, state.hasPos = event.X, event.Y, true
		return nil
	case "mouse_down":
		if state.down {
			if err := dispatch(proto.InputDispatchMouseEvent{
				Type:        proto.InputDispatchMouseEventTypeMouseReleased,
				X:           state.x,
				Y:           state.y,
				Button:      proto.InputMouseButtonLeft,
				Buttons:     intPtr(0),
				ClickCount:  1,
				PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
			}); err != nil {
				return err
			}
			state.down = false
		}
		if err := dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMouseMoved,
			X:           event.X,
			Y:           event.Y,
			Button:      proto.InputMouseButtonNone,
			Buttons:     intPtr(0),
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		}); err != nil {
			return err
		}
		state.x, state.y, state.hasPos = event.X, event.Y, true
		if err := dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMousePressed,
			X:           event.X,
			Y:           event.Y,
			Button:      proto.InputMouseButtonLeft,
			Buttons:     intPtr(1),
			ClickCount:  1,
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		}); err != nil {
			return err
		}
		state.down = true
		return nil
	case "mouse_up":
		if !state.down {
			state.x, state.y, state.hasPos = event.X, event.Y, true
			return nil
		}
		if !state.hasPos || state.x != event.X || state.y != event.Y {
			if err := dispatch(proto.InputDispatchMouseEvent{
				Type:        proto.InputDispatchMouseEventTypeMouseMoved,
				X:           event.X,
				Y:           event.Y,
				Button:      proto.InputMouseButtonLeft,
				Buttons:     intPtr(1),
				PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
			}); err != nil {
				return err
			}
			state.x, state.y, state.hasPos = event.X, event.Y, true
		}
		if err := dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMouseReleased,
			X:           event.X,
			Y:           event.Y,
			Button:      proto.InputMouseButtonLeft,
			Buttons:     intPtr(0),
			ClickCount:  1,
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		}); err != nil {
			return err
		}
		state.down = false
		return nil
	case "click":
		if state.down {
			if err := dispatch(proto.InputDispatchMouseEvent{
				Type:        proto.InputDispatchMouseEventTypeMouseReleased,
				X:           state.x,
				Y:           state.y,
				Button:      proto.InputMouseButtonLeft,
				Buttons:     intPtr(0),
				ClickCount:  1,
				PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
			}); err != nil {
				return err
			}
			state.down = false
		}
		if err := dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMouseMoved,
			X:           event.X,
			Y:           event.Y,
			Button:      proto.InputMouseButtonNone,
			Buttons:     intPtr(0),
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		}); err != nil {
			return err
		}
		state.x, state.y, state.hasPos = event.X, event.Y, true
		if err := dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMousePressed,
			X:           event.X,
			Y:           event.Y,
			Button:      proto.InputMouseButtonLeft,
			Buttons:     intPtr(1),
			ClickCount:  1,
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		}); err != nil {
			return err
		}
		return dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMouseReleased,
			X:           event.X,
			Y:           event.Y,
			Button:      proto.InputMouseButtonLeft,
			Buttons:     intPtr(0),
			ClickCount:  1,
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		})
	case "wheel":
		button := proto.InputMouseButtonNone
		buttons := 0
		if state.down {
			button = proto.InputMouseButtonLeft
			buttons = 1
		}
		return dispatch(proto.InputDispatchMouseEvent{
			Type:        proto.InputDispatchMouseEventTypeMouseWheel,
			X:           state.x,
			Y:           state.y,
			DeltaX:      event.DeltaX,
			DeltaY:      event.DeltaY,
			Button:      button,
			Buttons:     intPtr(buttons),
			PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
		})
	default:
		return errors.New("unsupported takeover input")
	}
}

func dispatchTakeoverKey(page *rod.Page, key string, modifiers uint) error {
	down, up, err := takeoverKeyEvents(key, modifiers)
	if err != nil {
		return errors.New("unsupported takeover key")
	}
	if err := down.Call(page); err != nil {
		return err
	}
	return up.Call(page)
}

func takeoverKeyEvents(key string, modifiers uint) (proto.InputDispatchKeyEvent, proto.InputDispatchKeyEvent, error) {
	if !allowedTakeoverKey(key) || modifiers > 15 {
		return proto.InputDispatchKeyEvent{}, proto.InputDispatchKeyEvent{}, errors.New("unsupported takeover key")
	}
	type keyMetadata struct {
		key     string
		code    string
		keyCode int
	}
	specialKeys := map[string]keyMetadata{
		"enter": {key: "Enter", code: "Enter", keyCode: 13}, "tab": {key: "Tab", code: "Tab", keyCode: 9},
		"escape": {key: "Escape", code: "Escape", keyCode: 27}, "backspace": {key: "Backspace", code: "Backspace", keyCode: 8},
		"delete": {key: "Delete", code: "Delete", keyCode: 46}, "arrowleft": {key: "ArrowLeft", code: "ArrowLeft", keyCode: 37},
		"arrowright": {key: "ArrowRight", code: "ArrowRight", keyCode: 39}, "arrowup": {key: "ArrowUp", code: "ArrowUp", keyCode: 38},
		"arrowdown": {key: "ArrowDown", code: "ArrowDown", keyCode: 40}, "home": {key: "Home", code: "Home", keyCode: 36},
		"end": {key: "End", code: "End", keyCode: 35}, "pageup": {key: "PageUp", code: "PageUp", keyCode: 33},
		"pagedown": {key: "PageDown", code: "PageDown", keyCode: 34}, "space": {key: " ", code: "Space", keyCode: 32},
		" ": {key: " ", code: "Space", keyCode: 32},
	}
	metadata, special := specialKeys[strings.ToLower(key)]
	var keydown, keyup proto.InputDispatchKeyEvent
	if special {
		keydown = proto.InputDispatchKeyEvent{Type: proto.InputDispatchKeyEventTypeRawKeyDown, Key: metadata.key, Code: metadata.code, WindowsVirtualKeyCode: metadata.keyCode, NativeVirtualKeyCode: metadata.keyCode, Modifiers: int(modifiers)}
		keyup = proto.InputDispatchKeyEvent{Type: proto.InputDispatchKeyEventTypeKeyUp, Key: metadata.key, Code: metadata.code, WindowsVirtualKeyCode: metadata.keyCode, NativeVirtualKeyCode: metadata.keyCode, Modifiers: int(modifiers)}
	} else {
		keyCode := input.Key(rune(key[0]))
		info := keyCode.Info()
		keydown = *keyCode.Encode(proto.InputDispatchKeyEventTypeKeyDown, int(modifiers))
		keyup = *keyCode.Encode(proto.InputDispatchKeyEventTypeKeyUp, int(modifiers))
		keydown.NativeVirtualKeyCode = info.KeyCode
		keyup.NativeVirtualKeyCode = info.KeyCode
		if modifiers&(input.ModifierControl|input.ModifierMeta|input.ModifierAlt) != 0 {
			keydown.Text = ""
			keydown.UnmodifiedText = info.Key
		}
	}
	return keydown, keyup, nil
}

func allowedTakeoverKey(key string) bool {
	switch strings.ToLower(key) {
	case "enter", "tab", "escape", "backspace", "delete", "arrowleft", "arrowright", "arrowup", "arrowdown", "home", "end", "pageup", "pagedown", "space":
		return true
	default:
		return len(key) == 1 && key >= " "
	}
}

func (t *persistentTakeover) effectiveGoal() Goal {
	var goal Goal
	if t.session != nil {
		goal = t.session.currentGoal()
	}
	if t.entry == nil {
		return goal
	}
	var (
		entryGoal          Goal
		entryChallenge     bool
		entryLoginRequired bool
	)
	if t.manager != nil {
		t.manager.mu.Lock()
		entryGoal = t.entry.options.Goal
		entryChallenge = t.entry.challenge
		entryLoginRequired = t.entry.loginRequired
		t.manager.mu.Unlock()
	} else {
		entryGoal = t.entry.options.Goal
		entryChallenge = t.entry.challenge
		entryLoginRequired = t.entry.loginRequired
	}
	if goal.SessionOrigin == "" {
		goal.SessionOrigin = entryGoal.SessionOrigin
	}
	if goal.Kind == "" {
		goal.Kind = entryGoal.Kind
	}
	if goal.CallbackURL == "" {
		goal.CallbackURL = entryGoal.CallbackURL
	}
	if goal.OAuthState == "" {
		goal.OAuthState = entryGoal.OAuthState
	}
	if entryLoginRequired && isSecurityChallengeGoalKind(goal.Kind) {
		goal.Kind = "login"
	} else if goal.Kind == "" && entryChallenge && !entryLoginRequired {
		goal.Kind = "waf"
	}
	return goal
}

func (t *persistentTakeover) LoginCleared(ctx context.Context) (bool, error) {
	goal := t.effectiveGoal()
	state, title, body, err := t.session.inspectTakeoverPage(ctx, goal)
	if err != nil {
		t.loginCandidate = ""
		t.loginSamples = 0
		return false, err
	}
	var cleared bool
	t.loginCandidate, t.loginSamples, cleared = nextTakeoverLoginCandidate(state, title, body, goal, t.loginCandidate, t.loginSamples)
	if !cleared {
		return false, nil
	}
	if t.manager.config.SaveResidentState != nil {
		captured, captureErr := t.session.CaptureResidentState()
		if captureErr != nil {
			return false, captureErr
		}
		if saveErr := t.manager.config.SaveResidentState(t.entry.accountID, captured); saveErr != nil {
			return false, saveErr
		}
	}
	t.manager.mu.Lock()
	if t.manager.persistent[t.path] == t.entry {
		t.entry.observed = true
		t.entry.loginRequired = false
		t.entry.challenge = false
		t.entry.lastActiveAt = t.manager.currentTime()
	}
	delete(t.manager.dormant, t.entry.accountID)
	t.manager.mu.Unlock()
	return true, nil
}

func isSecurityChallengeGoalKind(kind string) bool {
	return kind == "waf" || kind == "turnstile"
}

func oauthCallbackMatched(rawURL string, goal Goal) bool {
	if goal.Kind != "oauth" || goal.CallbackURL == "" || goal.OAuthState == "" {
		return false
	}
	current, err := url.Parse(rawURL)
	expected, expectedErr := url.Parse(goal.CallbackURL)
	if err != nil || expectedErr != nil {
		return false
	}
	if !strings.EqualFold(current.Scheme, expected.Scheme) || !strings.EqualFold(current.Host, expected.Host) || current.Path != expected.Path {
		return false
	}
	values := current.Query()
	return values.Get("state") == goal.OAuthState && values.Get("code") != "" && values.Get("error") == ""
}

func nextTakeoverLoginCandidate(state State, title, body string, goal Goal, previous string, samples int) (string, int, bool) {
	if !positiveTakeoverLoginState(state, title, body, goal) {
		return "", 0, false
	}
	digest := sha256.Sum256([]byte(strconv.Itoa(state.DocumentStatus) + "\x00" + state.URL + "\x00" + title + "\x00" + body))
	candidate := hex.EncodeToString(digest[:])
	if candidate != previous {
		return candidate, 1, false
	}
	samples++
	return candidate, samples, samples >= 2
}

func positiveTakeoverLoginState(state State, title, body string, goal Goal) bool {
	if goal.SessionOrigin == "" || !AllowedURL(state.URL, []string{goal.SessionOrigin}) {
		return false
	}
	if !state.Ready || state.LoginRequired || state.TOTPRequired || state.Challenge {
		return false
	}
	parsed, err := url.Parse(state.URL)
	if err != nil {
		return false
	}
	if !oauthCallbackMatched(state.URL, goal) && authenticationRoute(parsed.EscapedPath()+"/"+parsed.Fragment) {
		return false
	}
	if state.DocumentStatus >= http.StatusOK && state.DocumentStatus < http.StatusMultipleChoices {
		return state.PageObserved && strings.TrimSpace(body) != ""
	}
	if isSecurityChallengeGoalKind(goal.Kind) &&
		(state.DocumentStatus == http.StatusUnauthorized || state.DocumentStatus == http.StatusForbidden) {
		return true
	}
	return false
}

func authenticationRoute(raw string) bool {
	for _, segment := range strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool {
		return r == '/' || r == '#' || r == '?' || r == '&' || r == '=' || r == '_'
	}) {
		switch segment {
		case "login", "signin", "sign-in", "auth", "oauth", "sso", "totp", "2fa", "mfa", "challenge", "captcha", "verify", "verification":
			return true
		}
	}
	return false
}

func (t *persistentTakeover) Close() {
	t.once.Do(func() {
		releaseTimeout := t.closeTimeout
		if releaseTimeout <= 0 {
			releaseTimeout = takeoverCloseReleaseTimeout
		}
		if t.session != nil || t.dispatchMouse != nil {
			if t.session != nil {
				t.session.opMu.Lock()
			}
			if t.mouse.down && (t.dispatchMouse != nil || (t.session != nil && t.session.page != nil)) {
				ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
				var page *rod.Page
				if t.session != nil && t.session.page != nil {
					page = t.session.page.Context(ctx)
				}
				_ = t.mouseDispatcher(ctx, page)(proto.InputDispatchMouseEvent{
					Type:        proto.InputDispatchMouseEventTypeMouseReleased,
					X:           t.mouse.x,
					Y:           t.mouse.y,
					Button:      proto.InputMouseButtonLeft,
					Buttons:     intPtr(0),
					ClickCount:  1,
					PointerType: proto.InputDispatchMouseEventPointerTypeMouse,
				})
				cancel()
				t.mouse.down = false
				t.pointerDown.Store(false)
			}
			if t.session != nil {
				t.session.opMu.Unlock()
			}
		}
		if t.manager != nil {
			t.manager.mu.Lock()
			if t.entry != nil && t.manager.persistent[t.path] == t.entry {
				t.entry.leased = false
				t.entry.lastActiveAt = t.manager.currentTime()
			}
			t.manager.mu.Unlock()
		}
	})
}
