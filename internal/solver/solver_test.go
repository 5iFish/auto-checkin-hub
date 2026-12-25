package solver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestCompactRedactedPNGBoundsOversizedEvidence(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x), G: uint8(y), A: 255})
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, img); err != nil {
		t.Fatal(err)
	}
	oversized := append(append([]byte(nil), encoded.Bytes()...), bytes.Repeat([]byte{1}, (2<<20)+1)...)
	result := compactRedactedPNG(oversized, 2<<20)
	if len(result) == 0 || len(result) > 2<<20 {
		t.Fatalf("compacted evidence size=%d", len(result))
	}
	if _, err := png.Decode(bytes.NewReader(result)); err != nil {
		t.Fatalf("invalid compacted PNG: %v", err)
	}
}

type fakeFactory struct {
	opens []browser.OpenOptions
	make  func(int) (browser.Session, error)
}

func (f *fakeFactory) Open(ctx context.Context, o browser.OpenOptions) (browser.Session, error) {
	f.opens = append(f.opens, o)
	return f.make(len(f.opens))
}

type fakeSession struct {
	state    browser.State
	actions  []llm.Decision
	fills    []browser.LoginInput
	cookies  []browser.Cookie
	closed   bool
	promoted bool
	observe  func(*fakeSession) browser.State
	execute  func(*fakeSession, llm.Decision) error
	fill     func(*fakeSession, browser.LoginInput)
}

func (f *fakeSession) Navigate(ctx context.Context, u string) error             { f.state.URL = u; return nil }
func (f *fakeSession) SetCookies(ctx context.Context, c []browser.Cookie) error { return nil }
func (f *fakeSession) Observe(ctx context.Context, g browser.Goal) (browser.State, error) {
	if f.observe != nil {
		return f.observe(f), nil
	}
	return f.state, nil
}
func (f *fakeSession) Snapshot(ctx context.Context) (browser.Snapshot, error) {
	return browser.Snapshot{Image: []byte("sanitized-image"), MIMEType: "image/png", Width: 800, Height: 600, Marks: []llm.ElementMark{{ID: 1, X: 100, Y: 100, Width: 50, Height: 50, Tag: "button", Text: "confirm"}}}, nil
}
func (f *fakeSession) Execute(ctx context.Context, d llm.Decision) error {
	f.actions = append(f.actions, d)
	if f.execute != nil {
		return f.execute(f, d)
	}
	f.state.Completed = true
	return nil
}
func (f *fakeSession) FillLogin(ctx context.Context, in browser.LoginInput) (bool, error) {
	f.fills = append(f.fills, in)
	if f.fill != nil {
		f.fill(f, in)
	}
	return true, nil
}
func (f *fakeSession) Cookies(ctx context.Context, urls []string) ([]browser.Cookie, error) {
	if len(urls) == 1 && strings.Contains(urls[0], "site.test") {
		return []browser.Cookie{{Name: "session", Value: "site-cookie", Domain: "site.test", Path: "/"}}, nil
	}
	return f.cookies, nil
}
func (f *fakeSession) Close() error                        { f.closed = true; return nil }
func (f *fakeSession) PromoteResident(browser.State) error { f.promoted = true; return nil }

func testStore(t *testing.T) (*storage.Store, int64) {
	t.Helper()
	vault, err := storage.NewVault(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.TempDir(), vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	id, err := store.CreateAccount(context.Background(), "solver", "newapi", "https://site.test")
	if err != nil {
		t.Fatal(err)
	}
	return store, id
}
func baseAccess(id int64, kind string) Access {
	return Access{AccountID: id, ProfileKey: "account:1", AllowedOrigins: []string{"https://site.test", "https://identity.test"}, Goal: browser.Goal{Kind: kind}}
}
func makeSolver(t *testing.T, factory browser.Factory, vision Vision, store *storage.Store, access Access, alter func(*Options)) *Solver {
	t.Helper()
	options := Options{Browser: factory, Vision: vision, Store: store, PassiveChecks: 1, PollInterval: time.Millisecond, MaxSteps: 4, Now: func() time.Time { return time.Unix(59, 0) }, Sleep: func(context.Context, time.Duration) error { return nil }, Resolve: func(context.Context, provider.ChallengeRequest) (Access, error) { return access, nil }}
	if alter != nil {
		alter(&options)
	}
	s, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func visionServer(t *testing.T, handler func(http.ResponseWriter, *http.Request)) *llm.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(server.Close)
	c, err := llm.NewClient([]llm.Provider{{Name: "mock-vision", BaseURL: server.URL, Model: "vision", Enabled: true}}, llm.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func answer(w http.ResponseWriter, decision string) {
	_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": decision}}}})
}

func TestL2PassThroughNoVisionAndAudit(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK, PageObserved: true}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	var calls atomic.Int32
	vision := visionServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); answer(w, `{"action":"failed"}`) })
	s := makeSolver(t, factory, vision, store, baseAccess(id, "waf"), nil)
	result, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeWAF, URL: "https://site.test"})
	if !errors.Is(err, provider.ErrManualVerificationRequired) || result.ActionCompleted || result.ActionOutcome != "" || (result.EvidenceLevel != "" && result.EvidenceLevel != provider.EvidenceNone) || calls.Load() != 0 || !session.closed || len(factory.opens) != 1 {
		t.Fatalf("a clean WAF page must remain pending, result=%+v err=%v manual=%v calls=%d closed=%v opens=%d", result, err, errors.Is(err, provider.ErrManualVerificationRequired), calls.Load(), session.closed, len(factory.opens))
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil || len(traces) != 1 || traces[0].Status != "manual_verification_required" || traces[0].Metadata["business_confirmation"] != "pending_manual_verification" {
		t.Fatalf("%+v %v", traces, err)
	}
}

func TestCollectRejectsVisiblePageWithoutBusinessEvidence(t *testing.T) {
	access := baseAccess(0, "browser_action")
	session := &fakeSession{state: browser.State{URL: "https://site.test/console"}}
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, access, nil)

	_, err := s.collect(context.Background(), session, provider.ChallengeRequest{URL: "https://site.test/console"}, access, browser.State{
		URL:            "https://site.test/console",
		Ready:          true,
		DocumentStatus: http.StatusOK,
		Completed:      true,
	}, false)
	if err == nil {
		t.Fatal("visible HTTP 200 page without network or DOM check-in evidence must not be collected as success")
	}
}

func TestDetectedInteractiveChallengeStopsBeforeVisionActions(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/console", Ready: true, Challenge: true, DocumentStatus: http.StatusOK}}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("vision must not be used to interact with a security challenge")
		return llm.Decision{Action: llm.ActionFailed}, "deepseek", nil
	}}
	access := baseAccess(id, "browser_action")
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, vision, store, access, nil)
	_, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{
		Site: provider.SiteNewAPI, Type: provider.ChallengeUnknown, URL: "https://site.test/console",
		Metadata: map[string]string{"action": "browser_action"},
	})
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.Category != "manual_verification_required" {
		t.Fatalf("expected manual verification pending, got %v", err)
	}
	if len(session.actions) != 0 || vision.calls != 0 {
		t.Fatalf("interactive verification must not cause browser or model actions, actions=%v vision_calls=%d", session.actions, vision.calls)
	}
	if !session.promoted {
		t.Fatal("manual challenge failure did not request resident session promotion")
	}
	traces, traceErr := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if traceErr != nil || len(traces) == 0 || traces[0].Status != "manual_verification_required" {
		t.Fatalf("expected persisted manual-verification trace, traces=%+v err=%v", traces, traceErr)
	}
}

func TestSecurityChallengeDoesNotUseVisualActions(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{Challenge: true, Token: "challenge-token"}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := &scriptedVision{fn: func(int) (llm.Decision, string, error) {
		t.Error("security challenges must not be sent to a visual model")
		return llm.Decision{}, "", nil
	}}
	s := makeSolver(t, factory, vision, store, baseAccess(id, "turnstile"), func(o *Options) { o.SaveScreenshots = true })
	_, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeTurnstile, URL: "https://site.test"})
	if !errors.Is(err, provider.ErrManualVerificationRequired) || vision.calls != 0 || len(session.actions) != 0 || len(factory.opens) != 1 || !session.closed {
		t.Fatalf("interactive security verification must remain pending, err=%v vision_calls=%d actions=%v opens=%d closed=%v", err, vision.calls, session.actions, len(factory.opens), session.closed)
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil || len(traces) != 1 || traces[0].Status != "manual_verification_required" {
		t.Fatalf("manual verification must be auditable, traces=%+v err=%v", traces, err)
	}
}

func TestSecurityChallengeNeverSubmitsLocalLoginOrTOTP(t *testing.T) {
	for _, state := range []browser.State{
		{URL: "https://identity.test/login", LoginRequired: true, DocumentStatus: http.StatusOK},
		{URL: "https://identity.test/totp", TOTPRequired: true, DocumentStatus: http.StatusOK},
	} {
		session := &fakeSession{state: state}
		access := baseAccess(0, "waf")
		access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://identity.test", Username: "user", Password: "secret"}, TOTPSecret: "JBSWY3DPEHPK3PXP"}}
		s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}, nil, nil, access, func(o *Options) { o.MaxSteps = 1 })
		_, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeWAF, URL: state.URL})
		if !errors.Is(err, provider.ErrManualVerificationRequired) || len(session.fills) != 0 {
			t.Fatalf("security challenge submitted credentials or returned wrong status: fills=%d err=%v", len(session.fills), err)
		}
	}
}

func TestL3SanitizesVisionAndAuditAndKeepsScreenshotEvidence(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{URL: "https://site.test/", Ready: true, DocumentStatus: http.StatusOK}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	var requestBody string
	vision := visionServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		requestBody = string(raw)
		answer(w, `{"action":"retry","reason":"model-private-reason","text":"model-private-text"}`)
	})
	access := baseAccess(id, "browser_action")
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://site.test", Username: "local-user-secret", Password: "local-password-secret"}, TOTPSecret: "local-totp-secret"}}
	s := makeSolver(t, factory, vision, store, access, func(o *Options) { o.SaveScreenshots = true; o.MaxSteps = 1 })
	_, _ = s.SolveDetailed(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeUnknown, URL: "https://site.test", PageText: "request-private-secret", Metadata: map[string]string{"credential": "request-private-secret"}})
	for _, secret := range []string{"request-private-secret", "local-user-secret", "local-password-secret", "local-totp-secret"} {
		if strings.Contains(requestBody, secret) {
			t.Fatalf("vision request leaked %q", secret)
		}
	}
	for _, secret := range []string{"local-user-secret", "local-password-secret", "local-totp-secret"} {
		found := false
		for _, v := range factory.opens[0].SensitiveValues {
			if v == secret {
				found = true
			}
		}
		if !found {
			t.Fatalf("browser redaction did not receive sensitive value %q", secret)
		}
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(traces)
	for _, secret := range []string{"request-private-secret", "local-user-secret", "local-password-secret", "local-totp-secret", "model-private-reason", "model-private-text"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("audit trace leaked %q", secret)
		}
	}
	foundScreenshot := false
	var screenshotTraceID int64
	for _, trace := range traces {
		if trace.HasEvidence {
			foundScreenshot = true
			screenshotTraceID = trace.ID
			break
		}
	}
	if !foundScreenshot {
		t.Fatal("screenshot evidence was not retained when enabled")
	}
	evidence, err := store.GetChallengeTraceEvidence(context.Background(), screenshotTraceID)
	if err != nil || len(evidence) == 0 {
		t.Fatalf("screenshot evidence could not be read on demand: bytes=%d err=%v", len(evidence), err)
	}
}

func TestAuditMetadataOnlyStoresActionSpecificAllowlistedFields(t *testing.T) {
	store, id := testStore(t)
	s := makeSolver(t, &fakeFactory{make: func(int) (browser.Session, error) { return &fakeSession{}, nil }}, nil, store, baseAccess(id, "browser_action"), nil)
	decision := &llm.Decision{Action: llm.ActionClickMark, MarkID: 1, Ref: "@e1", Direction: "secret-direction", Key: "secret-key", X: 111, Y: 222, X2: 333, Y2: 444, Confidence: .8, Reason: "free-form secret", Text: "typed secret"}
	if err := s.trace(context.Background(), provider.ChallengeRequest{}, baseAccess(id, "browser_action"), 1, 1, "click_mark", "executed", "test", time.Now(), decision, []byte("image"), nil); err != nil {
		t.Fatal(err)
	}
	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 100)
	if err != nil || len(traces) != 1 {
		t.Fatalf("traces=%+v err=%v", traces, err)
	}
	metadata := traces[0].Metadata
	if metadata["mark_id"] != float64(1) || metadata["confidence"] != .8 {
		t.Fatalf("missing allowlisted action metadata: %v", metadata)
	}
	for _, field := range []string{"ref", "direction", "key", "x", "y", "x2", "y2", "reason", "text"} {
		if _, ok := metadata[field]; ok {
			t.Fatalf("field %s is not allowed for click_mark action: %v", field, metadata)
		}
	}
}

func TestScreenshotRetentionUsesInMemoryAtomicToggle(t *testing.T) {
	tests := []struct {
		name           string
		initialEnabled bool
		toggleTo       *bool
		wantSaved      bool
	}{
		{name: "default disabled"},
		{name: "initial enabled", initialEnabled: true, wantSaved: true},
		{name: "runtime toggle off overrides initial enabled", initialEnabled: true, toggleTo: boolPointer(false)},
		{name: "runtime toggle on overrides initial disabled", toggleTo: boolPointer(true), wantSaved: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, id := testStore(t)
			// Even if a conflicting legacy setting exists in DB, trace() must rely solely on
			// its in-memory atomic flag and never query SQLite per step.
			if err := store.SetSetting(context.Background(), "dashboard_preferences", map[string]any{
				"retain_redacted_screenshots": !tt.wantSaved,
			}); err != nil {
				t.Fatal(err)
			}
			s := &Solver{options: Options{Store: store, SaveScreenshots: tt.initialEnabled, Now: time.Now}}
			if tt.toggleTo != nil {
				s.SetSaveScreenshots(*tt.toggleTo)
			}
			if err := s.trace(context.Background(), provider.ChallengeRequest{}, baseAccess(id, "turnstile"), 1, 1, "snapshot", "observed", "", time.Now(), nil, []byte("redacted-test-image"), nil); err != nil {
				t.Fatal(err)
			}
			traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 10)
			if err != nil || len(traces) != 1 {
				t.Fatalf("trace was not persisted: count=%d err=%v", len(traces), err)
			}
			if saved := traces[0].HasEvidence; saved != tt.wantSaved {
				t.Fatalf("screenshot saved=%v, want %v", saved, tt.wantSaved)
			}
		})
	}
}

func boolPointer(value bool) *bool { return &value }

func TestOAuthLocalLoginTOTPAndCookieSeparation(t *testing.T) {
	store, id := testStore(t)
	session := &fakeSession{state: browser.State{LoginRequired: true}, cookies: []browser.Cookie{{Name: "session", Value: "rotated-idp", Domain: "identity.test"}, {Name: "session", Value: "site-cookie", Domain: "site.test"}}}
	session.fill = func(f *fakeSession, input browser.LoginInput) {
		if input.Password != "" {
			f.state.LoginRequired = false
			f.state.TOTPRequired = true
		} else {
			if input.OTP != "287082" {
				t.Errorf("TOTP=%q", input.OTP)
			}
			f.state.TOTPRequired = false
		}
	}
	session.execute = func(f *fakeSession, d llm.Decision) error {
		f.state.Completed = true
		f.state.Code = "oauth-code"
		f.state.Token = "site-token"
		f.state.URL = "https://site.test/callback?state=expected&code=oauth-code"
		return nil
	}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	vision := visionServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		for _, secret := range []string{"private-password", "287082", "GEZDGNBV", "oauth-code"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("模型收到凭据 %s", secret)
			}
		}
		answer(w, `{"action":"click_mark","mark_id":1}`)
	})
	access := baseAccess(id, "oauth")
	access.Goal.CallbackURL = "https://site.test/callback"
	access.Goal.OAuthState = "expected"
	access.Logins = []Login{{Input: browser.LoginInput{Origin: "https://identity.test", Username: "user", Password: "private-password"}, TOTPSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}}
	persisted := false
	s := makeSolver(t, factory, vision, store, access, func(o *Options) {
		o.Persist = func(ctx context.Context, a Access, r Result) error {
			persisted = true
			if len(r.Cookies) != 2 {
				t.Errorf("缺少第三方 Cookie")
			}
			return nil
		}
	})
	result, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeOAuth, URL: "https://identity.test/login"})
	if err != nil || len(session.fills) != 2 || !persisted || result.Solution.Code != "oauth-code" || result.SiteToken != "site-token" || result.Solution.Token != "" || result.Solution.Cookies["session"] != "site-cookie" {
		t.Fatalf("%+v %v fills=%+v", result, err, session.fills)
	}
}

func TestL4ModelAndProxyFailover(t *testing.T) {
	store, id := testStore(t)
	ctx := context.Background()
	_, err := store.CreateProxy(ctx, storage.Proxy{Name: "unbound", URL: "http://127.0.0.1:9000", Enabled: true, Priority: 0})
	if err != nil {
		t.Fatal(err)
	}
	firstID, err := store.CreateProxy(ctx, storage.Proxy{Name: "one", URL: "http://127.0.0.1:9001", AccountID: id, Enabled: true, Priority: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.CreateProxy(ctx, storage.Proxy{Name: "two", URL: "http://127.0.0.1:9002", AccountID: id, Enabled: true, Priority: 2})
	if err != nil {
		t.Fatal(err)
	}
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer primary.Close()
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, `{"action":"click_mark","mark_id":1}`) }))
	defer backup.Close()
	vision, err := llm.NewClient([]llm.Provider{{Name: "primary", BaseURL: primary.URL, Model: "x", Enabled: true, Priority: 1}, {Name: "backup", BaseURL: backup.URL, Model: "x", Enabled: true, Priority: 2}}, llm.Options{})
	if err != nil {
		t.Fatal(err)
	}
	session := &fakeSession{}
	session.execute = func(f *fakeSession, _ llm.Decision) error {
		f.state = browser.State{URL: "https://site.test", Ready: true, DocumentStatus: http.StatusOK, Completed: true, Outcome: provider.CheckInOutcomeSucceeded, EvidenceLevel: provider.EvidenceNetwork, EvidenceSummary: "check-in response confirmed"}
		return nil
	}
	factory := &fakeFactory{make: func(round int) (browser.Session, error) {
		if round == 1 {
			return nil, errors.New("proxy down with secret password")
		}
		return session, nil
	}}
	s := makeSolver(t, factory, vision, store, baseAccess(id, "browser_action"), nil)
	if _, err := s.Solve(ctx, provider.ChallengeRequest{Type: provider.ChallengeUnknown, URL: "https://site.test"}); err != nil {
		t.Fatal(err)
	}
	if len(factory.opens) != 2 || factory.opens[0].Proxy == nil || factory.opens[1].Proxy == nil || factory.opens[0].Proxy.URL != "http://127.0.0.1:9001" || factory.opens[1].Proxy.URL != "http://127.0.0.1:9002" {
		t.Fatalf("代理未按账号绑定切换: %+v", factory.opens)
	}
	first, err := store.GetProxy(ctx, firstID)
	if err != nil || first.FailureCount != 1 {
		t.Fatalf("%+v %v", first, err)
	}
	traces, err := store.ListChallengeTraces(ctx, id, time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tr := range traces {
		if tr.Metadata["model"] == "backup" {
			found = true
		}
	}
	if !found {
		t.Fatal("审计未记录备用模型")
	}
}

func TestFalseDoneIsNotSuccessAndBudgetBound(t *testing.T) {
	session := &fakeSession{}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	var calls atomic.Int32
	vision := visionServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); answer(w, `{"action":"done"}`) })
	s := makeSolver(t, factory, vision, nil, baseAccess(0, "browser_action"), func(o *Options) { o.MaxSteps = 3 })
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeUnknown, URL: "https://site.test"}); err == nil {
		t.Fatal("错误相信模型 done")
	}
	if calls.Load() != 3 || !session.closed {
		t.Fatalf("calls=%d closed=%v", calls.Load(), session.closed)
	}
}

func TestBrowserActionOptionalResponseOriginGuardAndCancellation(t *testing.T) {
	session := &fakeSession{}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	a := baseAccess(0, "browser_action")
	// 跨源 ResponseURL 仍必须被拒绝。
	a.Goal.ResponseURL = "https://evil.test/check"
	s := makeSolver(t, factory, nil, nil, a, nil)
	if _, err := s.Solve(context.Background(), provider.ChallengeRequest{URL: "https://site.test/console"}); err == nil {
		t.Fatal("网页签到接受了跨源响应 URL")
	}
	// 未配置 ResponseURL 同样合法（最小配置仅需 checkin_page_path），并正确响应取消。
	a.Goal.ResponseURL = ""
	a.Goal.ResponseSuccessKey = ""
	s = makeSolver(t, factory, nil, nil, a, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Solve(ctx, provider.ChallengeRequest{URL: "https://site.test/console"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestActionBoundary(t *testing.T) {
	snapshot := browser.Snapshot{Width: 100, Height: 100, Marks: []llm.ElementMark{{ID: 1}}}
	for _, d := range []llm.Decision{{Action: llm.ActionClick, X: 100}, {Action: llm.ActionDrag, X2: 200}, {Action: llm.ActionClickMark, MarkID: 2}} {
		if err := validateAction(d, snapshot); err == nil {
			t.Errorf("接受了 %+v", d)
		}
	}
	if got := CookieHeader([]browser.Cookie{{Name: "session", Value: "good", Domain: "site.test"}, {Name: "session", Value: "evil", Domain: "identity.test"}}, "https://site.test"); got != "session=good" {
		t.Fatal(got)
	}
}

func TestSolveDetailedRespectsConfiguredTraceRetentionLimits(t *testing.T) {
	store, id := testStore(t)
	now := time.Date(2026, time.January, 31, 12, 0, 0, 0, time.UTC)

	// Seed one trace older than 30 days (should be pruned), one 10 days old (must survive),
	// and 305 recent traces (beyond the legacy hardcoded 300-row cap, must all survive).
	if _, err := store.SaveChallengeTrace(context.Background(), storage.ChallengeTrace{
		AccountID: id, ChallengeType: "waf", Status: "expired_over_30d", CreatedAt: now.Add(-31 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	tenDaysOldID, err := store.SaveChallengeTrace(context.Background(), storage.ChallengeTrace{
		AccountID: id, ChallengeType: "waf", Status: "keep_10d_old", CreatedAt: now.Add(-10 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	var firstRecentID int64
	for i := 0; i < 305; i++ {
		traceID, err := store.SaveChallengeTrace(context.Background(), storage.ChallengeTrace{
			AccountID: id, ChallengeType: "waf", Status: "recent_seed", CreatedAt: now.Add(-time.Duration(305-i) * time.Minute),
		})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstRecentID = traceID
		}
	}

	session := &fakeSession{state: browser.State{URL: "https://site.test/", PageObserved: true, DocumentStatus: http.StatusUnauthorized}}
	factory := &fakeFactory{make: func(int) (browser.Session, error) { return session, nil }}
	s := makeSolver(t, factory, nil, store, baseAccess(id, "waf"), func(o *Options) {
		o.ChallengeTraceRetentionDays = 30
		o.ChallengeTraceMaxRows = 1000
		o.Now = func() time.Time { return now }
	})
	if _, err := s.SolveDetailed(context.Background(), provider.ChallengeRequest{Type: provider.ChallengeWAF, URL: "https://site.test"}); err != nil {
		t.Fatalf("SolveDetailed failed: %v", err)
	}

	traces, err := store.ListChallengeTraces(context.Background(), id, time.Time{}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var hasExpired, hasTenDaysOld, hasFirstRecent bool
	for _, tr := range traces {
		switch {
		case tr.Status == "expired_over_30d":
			hasExpired = true
		case tr.ID == tenDaysOldID:
			hasTenDaysOld = true
		case tr.ID == firstRecentID:
			hasFirstRecent = true
		}
	}
	if hasExpired {
		t.Fatal("trace older than 30 days should have been pruned")
	}
	if !hasTenDaysOld {
		t.Fatal("10-day-old trace was mistakenly deleted by SolveDetailed")
	}
	if !hasFirstRecent {
		t.Fatal("trace beyond 300 rows was mistakenly deleted by SolveDetailed")
	}
	if len(traces) < 306 {
		t.Fatalf("expected at least 306 surviving traces, got %d", len(traces))
	}
}

func ExampleNew() {
	_, err := New(Options{})
	fmt.Println(err != nil)
	// Output: true
}
