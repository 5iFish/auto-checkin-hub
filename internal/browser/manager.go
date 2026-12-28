package browser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod/lib/proto"
)

const (
	defaultNavigateTimeout = 30 * time.Second
	defaultLaunchTimeout   = 60 * time.Second
)

// maxResidentBrowsers caps total concurrent live Chromium processes globally
// (across both normal and resident sessions) to protect 1.6 GiB hosts.
const maxResidentBrowsers = 1

type Config struct {
	DataDir string
	Binary  string
	Headful bool
	// Stealth 控制是否移除 Chromium 的 enable-automation 默认标记，并关闭
	// AutomationControlled Blink feature；不改写浏览器原生 UA 或页面指纹。
	Stealth bool
	// DisableGPU 为低内存宿主机可选开关：为 true 时附加 --disable-gpu 与
	// --disable-software-rasterizer；默认 false 以保留 CloakBrowser WebGL 伪装能力。
	DisableGPU bool
	// FingerprintPlatform 控制 CloakBrowser 的 --fingerprint-platform 参数注入。
	// 空字符串按宿主机 OS 自动映射（Linux/Windows -> windows，macOS -> macos）；
	// 设为 "off" 时完全关闭 --fingerprint* 参数注入，以便秒级回滚标准 Chromium。
	FingerprintPlatform string
	// NavigateTimeout 控制页面导航与 WaitLoad 的单次子超时；默认 30s。
	NavigateTimeout time.Duration
	// LaunchTimeout 控制浏览器启动与 CDP 就绪阶段超时；默认 60s。
	LaunchTimeout time.Duration
	// ResidentIdleTTL 控制空闲常驻浏览器的自动回收时长；0 表示关闭后台自动回收。
	ResidentIdleTTL time.Duration
	// Deprecated and ignored: resident sessions are promoted strictly on-demand
	// when blocked and are never permanently pre-enabled by a static list.
	AutoResidentAccountIDs []int64
	// Deprecated and unused: kept only for signature compatibility.
	PersistResident    func(int64, bool) error
	LoadResidentState  func(int64) ([]byte, error)
	SaveResidentState  func(int64, []byte) error
	ClearResidentState func(int64) error
}

type Manager struct {
	config          Config
	mu              sync.Mutex
	active          map[string]bool
	activeNormal    map[string]Session
	closing         map[string]io.Closer
	unclosed        map[string]io.Closer
	resetting       map[string]bool
	persistent      map[string]*persistentSession
	dormant         map[int64]*dormantTakeover
	binaryMajor     map[string]int
	openSession     func(context.Context, OpenOptions) (Session, error)
	maxResidents    int
	residentPending int
	now             func() time.Time
	stopOnce        sync.Once
	stopReaper      chan struct{}
	reaperDone      chan struct{}
}

type dormantTakeover struct {
	accountID     int64
	profile       string
	loginRequired bool
	challenge     bool
	targetURL     string
	goalKind      string
	sessionOrigin string
	reason        string
	evictedAt     time.Time
}

type persistentSession struct {
	session          Session
	leased           bool
	options          OpenOptions
	proxyFingerprint string
	accountID        int64
	loginRequired    bool
	challenge        bool
	observed         bool
	targetURL        string
	lastActiveAt     time.Time
	profilePath      string
}

func NewManager(config Config) *Manager {
	manager := &Manager{
		config:       config,
		active:       map[string]bool{},
		activeNormal: map[string]Session{},
		closing:      map[string]io.Closer{},
		unclosed:     map[string]io.Closer{},
		resetting:    map[string]bool{},
		persistent:   map[string]*persistentSession{},
		dormant:      map[int64]*dormantTakeover{},
		binaryMajor:  map[string]int{},
		maxResidents: maxResidentBrowsers,
		now:          time.Now,
	}
	manager.openSession = manager.openFresh
	if config.ResidentIdleTTL > 0 {
		manager.stopReaper = make(chan struct{})
		manager.reaperDone = make(chan struct{})
		go manager.runIdleReaper()
	}
	return manager
}

func (m *Manager) currentTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *Manager) resolveBinaryMajorVersion(ctx context.Context, bin string) int {
	if strings.TrimSpace(bin) == "" {
		return 0
	}
	m.mu.Lock()
	if major, ok := m.binaryMajor[bin]; ok && major > 0 {
		m.mu.Unlock()
		return major
	}
	m.mu.Unlock()

	major := detectBinaryMajorVersion(ctx, bin)
	if major > 0 {
		m.mu.Lock()
		if m.binaryMajor == nil {
			m.binaryMajor = map[string]int{}
		}
		m.binaryMajor[bin] = major
		m.mu.Unlock()
	}
	return major
}

func (m *Manager) runIdleReaper() {
	defer close(m.reaperDone)
	interval := m.config.ResidentIdleTTL / 2
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopReaper:
			return
		case <-ticker.C:
			m.reapIdleResidents()
		}
	}
}

func (m *Manager) reapIdleResidents() {
	_ = m.retryUnclosedSessions()
	ttl := m.config.ResidentIdleTTL
	if ttl <= 0 {
		return
	}
	now := m.currentTime()
	var expired []*persistentSession

	m.mu.Lock()
	for path, entry := range m.persistent {
		if entry.leased || m.resetting[path] {
			continue
		}
		if entry.lastActiveAt.IsZero() || now.Sub(entry.lastActiveAt) >= ttl {
			if entry.profilePath == "" {
				entry.profilePath = path
			}
			m.recordDormantLocked(entry, "idle_reclaimed")
			delete(m.persistent, path)
			m.closing[path] = entry.session
			expired = append(expired, entry)
		}
	}
	m.mu.Unlock()

	for _, entry := range expired {
		m.saveSessionRuntimeState(entry.accountID, entry.session)
		closeErr := entry.session.Close()
		m.mu.Lock()
		delete(m.closing, entry.profilePath)
		if closeErr != nil {
			m.unclosed[entry.profilePath] = entry.session
			m.mu.Unlock()
			log.Printf("browser idle_resident_close_failed account=%d reason=%v", entry.accountID, closeErr)
			continue
		}
		m.mu.Unlock()
		log.Printf("browser idle_resident_reclaimed account=%d idle=%s", entry.accountID, now.Sub(entry.lastActiveAt).Round(time.Second))
	}
}

// ProfilePath 只使用哈希目录名，拒绝空身份，避免路径穿越及明文身份泄露。
func ProfilePath(dataDir, key string) (string, error) {
	if dataDir == "" || strings.TrimSpace(key) == "" {
		return "", errors.New("浏览器数据目录与 Profile 身份不能为空")
	}
	digest := sha256.Sum256([]byte(key))
	return filepath.Join(dataDir, "profiles", hex.EncodeToString(digest[:16])), nil
}

func prepareProfileDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return os.Chmod(path, 0700)
}

// Open opens a browser session using the account's canonical persistent profile
// directory under a single global Chromium lifecycle:
//   - If an idle live resident already exists for the account with matching
//     proxy/origins, reuse it directly.
//   - Otherwise enforce the global live Chromium cap (evicting idle residents
//     after persisting their encrypted runtime_state), launch Chromium with the
//     account's own canonical profile, and restore saved encrypted runtime_state.
//   - Normal non-blocked sessions save their latest runtime_state and wait for
//     Chromium exit on Close(); blocked sessions promote in-place via
//     PromoteResident with zero process transfer or directory rename.
func (m *Manager) trackUnclosed(path string, closer io.Closer) {
	if path == "" || closer == nil {
		return
	}
	m.mu.Lock()
	m.unclosed[path] = closer
	m.mu.Unlock()
}

func (m *Manager) retryUnclosedSessions() error {
	type item struct {
		path   string
		closer io.Closer
	}
	m.mu.Lock()
	if len(m.unclosed) == 0 {
		m.mu.Unlock()
		return nil
	}
	pending := make([]item, 0, len(m.unclosed))
	for path, closer := range m.unclosed {
		delete(m.unclosed, path)
		m.closing[path] = closer
		pending = append(pending, item{path: path, closer: closer})
	}
	m.mu.Unlock()

	var combined error
	for _, entry := range pending {
		err := entry.closer.Close()
		m.mu.Lock()
		delete(m.closing, entry.path)
		if err != nil {
			m.unclosed[entry.path] = entry.closer
			combined = errors.Join(combined, err)
		}
		m.mu.Unlock()
	}
	return combined
}

func (m *Manager) Open(ctx context.Context, options OpenOptions) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := m.retryUnclosedSessions(); err != nil {
		return nil, fmt.Errorf("存在未退出的浏览器进程，已阻止新启动: %w", err)
	}
	storagePlan, err := normalizeStorageInjection(options)
	if err != nil {
		return nil, err
	}
	path, err := ProfilePath(m.config.DataDir, options.ProfileKey)
	if err != nil {
		return nil, err
	}
	fingerprint := proxyFingerprint(options.Proxy)
	var stale *persistentSession
	var evicted []*persistentSession

	m.mu.Lock()
	if m.activeNormal[path] != nil || m.closing[path] != nil || m.unclosed[path] != nil || m.resetting[path] {
		m.mu.Unlock()
		return nil, errors.New("该 Profile 已有活动会话")
	}
	entry := m.persistent[path]
	if entry != nil {
		if entry.leased {
			m.mu.Unlock()
			return nil, errors.New("该持久化浏览器会话正在使用")
		}
		if entry.proxyFingerprint != fingerprint || !sameOrigins(entry.options.AllowedOrigins, options.AllowedOrigins) {
			if entry.profilePath == "" {
				entry.profilePath = path
			}
			delete(m.persistent, path)
			m.closing[path] = entry.session
			stale = entry
			entry = nil
		}
		if entry != nil && !isSessionAlive(entry.session) {
			if entry.profilePath == "" {
				entry.profilePath = path
			}
			delete(m.persistent, path)
			m.closing[path] = entry.session
			stale = entry
			entry = nil
		}
	}
	if entry != nil {
		entry.leased = true
		entry.lastActiveAt = m.currentTime()
		m.mu.Unlock()
		if rod, ok := entry.session.(*rodSession); ok {
			if configureErr := rod.configureStorageInjectionForOptions(storagePlan, options); configureErr != nil {
				m.mu.Lock()
				if current := m.persistent[path]; current == entry {
					current.leased = false
					current.lastActiveAt = m.currentTime()
				}
				m.mu.Unlock()
				return nil, configureErr
			}
		}
		m.mu.Lock()
		if current := m.persistent[path]; current == entry {
			current.options = options
		}
		m.mu.Unlock()
		return m.newPersistentLease(path, entry, options), nil
	}
	m.mu.Unlock()

	if stale != nil {
		if retireErr := m.retireEvictedResident(stale, false); retireErr != nil {
			return nil, retireErr
		}
	}

	m.mu.Lock()
	if m.activeNormal[path] != nil || m.closing[path] != nil || m.unclosed[path] != nil || m.resetting[path] || m.persistent[path] != nil {
		m.mu.Unlock()
		return nil, errors.New("该 Profile 已有活动会话")
	}
	evicted, err = m.reserveBrowserSlotLocked()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Unlock()

	for _, candidate := range evicted {
		if retireErr := m.retireEvictedResident(candidate, true); retireErr != nil {
			m.releaseReservedBrowserSlot()
			return nil, retireErr
		}
	}

	// Bound only the Launch/connect phase with LaunchTimeout and upstream ctx;
	// once openSession returns, the running Chromium lifetime is decoupled so
	// PromoteResident can keep it alive beyond a single request ctx.
	launchTimeout := m.config.LaunchTimeout
	if launchTimeout <= 0 {
		launchTimeout = defaultLaunchTimeout
	}
	launchCtx, launchCancel := context.WithTimeout(ctx, launchTimeout)
	session, openErr := m.openSession(launchCtx, options)
	launchCancel()
	if openErr != nil {
		m.releaseReservedBrowserSlot()
		return nil, openErr
	}
	if m.config.LoadResidentState != nil {
		state, loadErr := m.config.LoadResidentState(options.AccountID)
		if loadErr != nil {
			m.closeUnregisteredSession(path, session)
			m.releaseReservedBrowserSlot()
			return nil, loadErr
		}
		if len(state) != 0 {
			restorer, ok := session.(interface{ RestoreResidentState([]byte) error })
			if !ok {
				m.closeUnregisteredSession(path, session)
				m.releaseReservedBrowserSlot()
				return nil, errors.New("browser session cannot restore saved runtime state")
			}
			if restoreErr := restorer.RestoreResidentState(state); restoreErr != nil {
				m.closeUnregisteredSession(path, session)
				m.releaseReservedBrowserSlot()
				return nil, restoreErr
			}
		}
	}

	m.mu.Lock()
	if m.persistent[path] != nil || m.activeNormal[path] != nil || m.closing[path] != nil || m.unclosed[path] != nil {
		m.releaseReservedBrowserSlotLocked()
		m.mu.Unlock()
		m.closeUnregisteredSession(path, session)
		return nil, errors.New("浏览器会话并发初始化冲突")
	}
	m.activeNormal[path] = session
	m.releaseReservedBrowserSlotLocked()
	m.mu.Unlock()
	return &managedSession{
		Session:     session,
		manager:     m,
		options:     options,
		path:        path,
		fingerprint: fingerprint,
	}, nil
}

func (m *Manager) closeUnregisteredSession(path string, session Session) {
	if session == nil {
		return
	}
	if closeErr := session.Close(); closeErr != nil {
		log.Printf("browser rollback_close_failed profile=%s reason=%v", filepath.Base(path), closeErr)
		if path != "" {
			m.mu.Lock()
			m.unclosed[path] = session
			m.mu.Unlock()
		}
	}
}

func (m *Manager) newPersistentLease(path string, entry *persistentSession, options OpenOptions) *persistentLease {
	lease := &persistentLease{
		Session: entry.session,
		manager: m,
		entry:   entry,
		path:    path,
		options: options,
	}
	return lease
}

// reserveBrowserSlotLocked reserves global capacity for one new live Chromium
// process across both normal and resident sessions. Caller must hold m.mu.
// Idle residents are evicted least-recently-used first so live Chromium count
// never exceeds maxResidentBrowsers.
func (m *Manager) reserveBrowserSlotLocked() ([]*persistentSession, error) {
	if m.residentPending < 0 {
		m.residentPending = 0
	}
	limit := m.maxResidents
	if limit <= 0 {
		limit = maxResidentBrowsers
	}
	live := len(m.persistent) + len(m.activeNormal) + len(m.closing) + len(m.unclosed) + m.residentPending
	needed := live - limit + 1
	if needed <= 0 {
		m.residentPending++
		return nil, nil
	}
	type candidate struct {
		path  string
		entry *persistentSession
	}
	candidates := make([]candidate, 0, len(m.persistent))
	for path, entry := range m.persistent {
		if entry.leased || m.resetting[path] {
			continue
		}
		candidates = append(candidates, candidate{path: path, entry: entry})
	}
	if len(candidates) < needed {
		return nil, errors.New("当前浏览器会话正在使用，无法启动新的浏览器进程")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].entry.lastActiveAt.Equal(candidates[j].entry.lastActiveAt) {
			return candidates[i].path < candidates[j].path
		}
		return candidates[i].entry.lastActiveAt.Before(candidates[j].entry.lastActiveAt)
	})
	evicted := make([]*persistentSession, 0, needed)
	for i := 0; i < needed; i++ {
		if candidates[i].entry.profilePath == "" {
			candidates[i].entry.profilePath = candidates[i].path
		}
		m.recordDormantLocked(candidates[i].entry, "evicted")
		delete(m.persistent, candidates[i].path)
		m.closing[candidates[i].path] = candidates[i].entry.session
		evicted = append(evicted, candidates[i].entry)
	}
	m.residentPending++
	return evicted, nil
}

func (m *Manager) recordDormantLocked(entry *persistentSession, reason string) {
	if entry == nil || entry.accountID <= 0 || (!entry.loginRequired && !entry.challenge) {
		return
	}
	if m.dormant == nil {
		m.dormant = map[int64]*dormantTakeover{}
	}
	goalKind := entry.options.Goal.Kind
	sessionOrigin := entry.options.Goal.SessionOrigin
	if rod, ok := entry.session.(*rodSession); ok {
		if current := rod.currentGoal(); current.Kind != "" || current.SessionOrigin != "" {
			if current.Kind != "" {
				goalKind = current.Kind
			}
			if current.SessionOrigin != "" {
				sessionOrigin = current.SessionOrigin
			}
		}
	}
	profile := filepath.Base(entry.profilePath)
	m.dormant[entry.accountID] = &dormantTakeover{
		accountID:     entry.accountID,
		profile:       profile,
		loginRequired: entry.loginRequired,
		challenge:     entry.challenge,
		targetURL:     entry.targetURL,
		goalKind:      goalKind,
		sessionOrigin: sessionOrigin,
		reason:        reason,
		evictedAt:     m.currentTime(),
	}
}

func (m *Manager) releaseReservedBrowserSlot() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseReservedBrowserSlotLocked()
}

func (m *Manager) releaseReservedBrowserSlotLocked() {
	if m.residentPending > 0 {
		m.residentPending--
	}
}

func (m *Manager) saveSessionRuntimeState(accountID int64, session Session) {
	if m.config.SaveResidentState == nil || session == nil {
		return
	}
	capturer, ok := session.(interface{ CaptureResidentState() ([]byte, error) })
	if !ok {
		return
	}
	state, captureErr := capturer.CaptureResidentState()
	if captureErr != nil {
		log.Printf("browser runtime_state_capture_failed account=%d reason=%v", accountID, captureErr)
		return
	}
	if len(state) == 0 {
		return
	}
	if saveErr := m.config.SaveResidentState(accountID, state); saveErr != nil {
		log.Printf("browser runtime_state_save_failed account=%d reason=%v", accountID, saveErr)
	}
}

func (m *Manager) retireEvictedResident(entry *persistentSession, saveState bool) error {
	if entry == nil {
		return nil
	}
	if saveState {
		m.saveSessionRuntimeState(entry.accountID, entry.session)
	}
	closeErr := entry.session.Close()
	m.mu.Lock()
	if entry.profilePath != "" {
		delete(m.closing, entry.profilePath)
	}
	if closeErr != nil {
		if entry.profilePath != "" {
			m.unclosed[entry.profilePath] = entry.session
		}
		m.mu.Unlock()
		log.Printf("browser resident_close_failed account=%d reason=%v", entry.accountID, closeErr)
		return fmt.Errorf("关闭已有常驻浏览器失败，已阻止新启动: %w", closeErr)
	}
	m.mu.Unlock()
	return nil
}

type managedSession struct {
	Session
	manager     *Manager
	options     OpenOptions
	path        string
	fingerprint string
	mu          sync.Mutex
	resident    bool
	blocked     bool
	closed      bool
}

func (s *managedSession) ReportState(state State) {
	s.mu.Lock()
	isBlocked := state.LoginRequired || state.TOTPRequired || state.Challenge
	s.blocked = isBlocked
	resident := s.resident
	path := s.path
	s.mu.Unlock()

	if (state.LoginRequired || state.TOTPRequired) && s.manager != nil && s.manager.config.ClearResidentState != nil {
		if err := s.manager.config.ClearResidentState(s.options.AccountID); err != nil {
			log.Printf("browser resident_state_clear_failed account=%d reason=%v", s.options.AccountID, err)
		}
	}
	if resident && s.manager != nil && path != "" {
		s.manager.mu.Lock()
		if entry := s.manager.persistent[path]; entry != nil && entry.session == s.Session {
			entry.observed = true
			entry.loginRequired = state.LoginRequired || state.TOTPRequired
			entry.challenge = state.Challenge
			if strings.TrimSpace(state.URL) != "" {
				entry.targetURL = strings.TrimSpace(state.URL)
			}
			entry.lastActiveAt = s.manager.currentTime()
		}
		s.manager.mu.Unlock()
	}
}

// PromoteResident marks an already-running normal browser session resident
// in-place (same Chromium process, same canonical account profile directory,
// zero process transfer or directory rename).
func (s *managedSession) PromoteResident(state State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resident {
		return nil
	}
	path := s.path
	if path == "" {
		var err error
		path, err = ProfilePath(s.manager.config.DataDir, s.options.ProfileKey)
		if err != nil {
			return err
		}
		s.path = path
	}
	fingerprint := s.fingerprint
	if fingerprint == "" {
		fingerprint = proxyFingerprint(s.options.Proxy)
		s.fingerprint = fingerprint
	}

	s.manager.mu.Lock()
	if current := s.manager.persistent[path]; current != nil {
		if current.session == s.Session {
			s.resident = true
			current.lastActiveAt = s.manager.currentTime()
			s.manager.mu.Unlock()
			return nil
		}
		s.manager.mu.Unlock()
		return errors.New("a different resident browser already exists for this profile")
	}

	// If this session already owns an activeNormal slot, promoting it in-place
	// transfers that exact slot into persistent without increasing live count.
	_, ownedNormalSlot := s.manager.activeNormal[path]
	var evicted []*persistentSession
	if !ownedNormalSlot {
		var err error
		evicted, err = s.manager.reserveBrowserSlotLocked()
		if err != nil {
			s.manager.mu.Unlock()
			return err
		}
	}
	s.manager.mu.Unlock()

	for _, candidate := range evicted {
		if retireErr := s.manager.retireEvictedResident(candidate, true); retireErr != nil {
			if !ownedNormalSlot {
				s.manager.releaseReservedBrowserSlot()
			}
			return retireErr
		}
	}

	s.manager.mu.Lock()
	if current := s.manager.persistent[path]; current != nil {
		if !ownedNormalSlot {
			s.manager.releaseReservedBrowserSlotLocked()
		}
		if current.session == s.Session {
			s.resident = true
			current.lastActiveAt = s.manager.currentTime()
			s.manager.mu.Unlock()
			return nil
		}
		s.manager.mu.Unlock()
		return errors.New("a different resident browser already exists for this profile")
	}
	delete(s.manager.activeNormal, path)
	delete(s.manager.active, path)
	delete(s.manager.dormant, s.options.AccountID)
	s.manager.persistent[path] = &persistentSession{
		session:          s.Session,
		options:          s.options,
		profilePath:      path,
		proxyFingerprint: fingerprint,
		accountID:        s.options.AccountID,
		leased:           true,
		observed:         true,
		loginRequired:    state.LoginRequired || state.TOTPRequired,
		challenge:        state.Challenge,
		targetURL:        strings.TrimSpace(state.URL),
		lastActiveAt:     s.manager.currentTime(),
	}
	if !ownedNormalSlot {
		s.manager.releaseReservedBrowserSlotLocked()
	}
	s.resident = true
	s.blocked = true
	s.manager.mu.Unlock()

	if !state.LoginRequired && !state.TOTPRequired {
		s.manager.saveSessionRuntimeState(s.options.AccountID, s.Session)
	}
	return nil
}

func (s *managedSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	resident := s.resident
	blocked := s.blocked
	path := s.path
	s.mu.Unlock()

	if resident {
		if path == "" && s.manager != nil {
			path, _ = ProfilePath(s.manager.config.DataDir, s.options.ProfileKey)
		}
		if s.manager != nil && path != "" {
			s.manager.mu.Lock()
			if entry := s.manager.persistent[path]; entry != nil && entry.session == s.Session {
				entry.leased = false
				entry.lastActiveAt = s.manager.currentTime()
			}
			s.manager.mu.Unlock()
		}
		return nil
	}

	// Normal non-blocked task: persist latest encrypted runtime_state before
	// closing Chromium, and release the global active slot only AFTER exit.
	if !blocked && s.manager != nil {
		s.manager.saveSessionRuntimeState(s.options.AccountID, s.Session)
		s.manager.mu.Lock()
		delete(s.manager.dormant, s.options.AccountID)
		s.manager.mu.Unlock()
	}
	closeErr := s.Session.Close()
	if s.manager != nil && path != "" {
		s.manager.mu.Lock()
		if closeErr == nil {
			if s.manager.activeNormal[path] == s.Session {
				delete(s.manager.activeNormal, path)
			}
		} else {
			if s.manager.activeNormal[path] == s.Session {
				delete(s.manager.activeNormal, path)
			}
			s.manager.unclosed[path] = s.Session
		}
		s.manager.mu.Unlock()
	}
	return closeErr
}

func (m *Manager) persistentEnabled(accountID int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, entry := range m.persistent {
		if entry.accountID == accountID {
			return true
		}
	}
	return false
}

type persistentLease struct {
	Session
	manager   *Manager
	entry     *persistentSession
	path      string
	options   OpenOptions
	once      sync.Once
	closeErr  error
	mu        sync.Mutex
	observed  bool
	promoted  bool
	completed bool
}

func (l *persistentLease) ReportState(state State) {
	l.mu.Lock()
	l.observed = true
	l.mu.Unlock()
	if (state.LoginRequired || state.TOTPRequired) && l.manager != nil && l.manager.config.ClearResidentState != nil {
		if err := l.manager.config.ClearResidentState(l.options.AccountID); err != nil {
			log.Printf("browser resident_state_clear_failed account=%d reason=%v", l.options.AccountID, err)
		}
	}
	if l.manager != nil {
		l.manager.mu.Lock()
		if current := l.manager.persistent[l.path]; current == l.entry {
			current.observed = true
			current.loginRequired = state.LoginRequired || state.TOTPRequired
			current.challenge = state.Challenge
			if strings.TrimSpace(state.URL) != "" {
				current.targetURL = strings.TrimSpace(state.URL)
			}
			current.lastActiveAt = l.manager.currentTime()
		}
		l.manager.mu.Unlock()
	}
}

func (l *persistentLease) PromoteResident(state State) error {
	l.mu.Lock()
	l.promoted = true
	l.observed = true
	l.mu.Unlock()
	if l.manager != nil {
		l.manager.mu.Lock()
		if current := l.manager.persistent[l.path]; current == l.entry {
			current.observed = true
			current.loginRequired = state.LoginRequired || state.TOTPRequired
			current.challenge = state.Challenge
			if strings.TrimSpace(state.URL) != "" {
				current.targetURL = strings.TrimSpace(state.URL)
			}
			current.lastActiveAt = l.manager.currentTime()
		}
		delete(l.manager.dormant, l.options.AccountID)
		l.manager.mu.Unlock()
		if !state.LoginRequired && !state.TOTPRequired {
			l.manager.saveSessionRuntimeState(l.options.AccountID, l.Session)
		}
	}
	return nil
}

func (l *persistentLease) MarkCompleted() {
	l.mu.Lock()
	l.completed = true
	l.mu.Unlock()
}

func (l *persistentLease) Close() error {
	l.once.Do(func() {
		if l.manager == nil {
			return
		}
		l.mu.Lock()
		promoted := l.promoted
		completed := l.completed
		observed := l.observed
		l.mu.Unlock()

		l.manager.mu.Lock()
		current := l.manager.persistent[l.path]
		if current != l.entry {
			l.manager.mu.Unlock()
			return
		}
		shouldRetire := !promoted && (completed || (observed && !current.loginRequired && !current.challenge))
		if !shouldRetire {
			current.leased = false
			current.lastActiveAt = l.manager.currentTime()
			l.manager.mu.Unlock()
			return
		}
		delete(l.manager.persistent, l.path)
		delete(l.manager.dormant, current.accountID)
		l.manager.closing[l.path] = current.session
		l.manager.mu.Unlock()

		l.manager.saveSessionRuntimeState(current.accountID, current.session)
		closeErr := current.session.Close()
		l.manager.mu.Lock()
		delete(l.manager.closing, l.path)
		if closeErr != nil {
			l.manager.unclosed[l.path] = current.session
		}
		l.manager.mu.Unlock()
		l.closeErr = closeErr
	})
	return l.closeErr
}

type PersistentStateReporter interface{ ReportState(State) }

func sameOrigins(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func proxyFingerprint(p *Proxy) string {
	if p == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(p.URL + "\x00" + p.Username + "\x00" + p.Password))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) PersistentStatuses() []PersistentStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	statuses := make([]PersistentStatus, 0, len(m.persistent))
	for path, entry := range m.persistent {
		alive := isSessionAlive(entry.session)
		statuses = append(statuses, PersistentStatus{
			AccountID:     entry.accountID,
			Profile:       filepath.Base(path),
			Configured:    true,
			Resident:      alive,
			Active:        entry.leased,
			Alive:         alive,
			Observed:      entry.observed,
			LoginRequired: entry.loginRequired,
			Challenge:     entry.challenge,
			State:         "live",
			TargetURL:     entry.targetURL,
		})
	}
	return statuses
}

// DormantTakeovers returns accounts whose blocked resident browser was evicted
// by another job or reclaimed by idle TTL and can be re-launched on demand into
// manual takeover while preserving the global single-Chromium cap.
func (m *Manager) DormantTakeovers() []PersistentStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	liveIDs := make(map[int64]bool, len(m.persistent))
	for _, entry := range m.persistent {
		liveIDs[entry.accountID] = true
	}
	statuses := make([]PersistentStatus, 0, len(m.dormant))
	for accountID, item := range m.dormant {
		if item == nil || liveIDs[accountID] {
			continue
		}
		statuses = append(statuses, PersistentStatus{
			AccountID:     item.accountID,
			Profile:       item.profile,
			Configured:    true,
			Resident:      false,
			Active:        false,
			Alive:         false,
			Observed:      true,
			LoginRequired: item.loginRequired,
			Challenge:     item.challenge,
			Resumable:     true,
			State:         "dormant",
			Reason:        item.reason,
			TargetURL:     item.targetURL,
		})
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].AccountID < statuses[j].AccountID })
	return statuses
}

// ResumeTakeover launches (or reuses) an account's canonical Profile browser on
// demand, navigates to targetURL, promotes it as an idle blocked resident under
// the global single-Chromium limit and ResidentIdleTTL, and leaves it ready for
// AcquirePersistentTakeover.
func (m *Manager) ResumeTakeover(ctx context.Context, options OpenOptions, cookies []Cookie, targetURL string, loginRequired, challenge bool) error {
	if options.AccountID <= 0 {
		return errors.New("invalid account id for takeover resume")
	}
	if strings.TrimSpace(options.ProfileKey) == "" {
		options.ProfileKey = fmt.Sprintf("account:%d", options.AccountID)
	}
	fingerprint := proxyFingerprint(options.Proxy)
	m.mu.Lock()
	for _, entry := range m.persistent {
		if entry.accountID != options.AccountID {
			continue
		}
		if entry.leased {
			m.mu.Unlock()
			return errors.New("账号浏览器正在执行签到")
		}
		if isSessionAlive(entry.session) && (entry.loginRequired || entry.challenge) && entry.proxyFingerprint == fingerprint && sameOrigins(entry.options.AllowedOrigins, options.AllowedOrigins) {
			if entry.options.Goal.SessionOrigin == "" {
				entry.options.Goal.SessionOrigin = options.Goal.SessionOrigin
			}
			if entry.options.Goal.Kind == "" {
				entry.options.Goal.Kind = options.Goal.Kind
			}
			if rod, ok := entry.session.(*rodSession); ok {
				rod.mergeMissingGoal(entry.options.Goal)
			}
			entry.lastActiveAt = m.currentTime()
			m.mu.Unlock()
			return nil
		}
	}
	var savedDormant *dormantTakeover
	if d := m.dormant[options.AccountID]; d != nil {
		copyDormant := *d
		savedDormant = &copyDormant
	}
	m.mu.Unlock()

	if targetURL == "" && savedDormant != nil {
		targetURL = savedDormant.targetURL
	}
	if !loginRequired && !challenge {
		if savedDormant != nil {
			loginRequired = savedDormant.loginRequired
			challenge = savedDormant.challenge
		}
		if !loginRequired && !challenge {
			challenge = true
		}
	}
	if savedDormant != nil {
		if savedDormant.goalKind != "" {
			options.Goal.Kind = savedDormant.goalKind
		}
		if options.Goal.SessionOrigin == "" && savedDormant.sessionOrigin != "" {
			options.Goal.SessionOrigin = savedDormant.sessionOrigin
		}
	} else if loginRequired && !challenge && (options.Goal.Kind == "" || isSecurityChallengeGoalKind(options.Goal.Kind)) {
		options.Goal.Kind = "login"
	}

	session, err := m.Open(ctx, options)
	if err != nil {
		return err
	}
	if len(cookies) > 0 {
		if err := session.SetCookies(ctx, cookies); err != nil {
			_ = session.Close()
			return err
		}
	}
	if strings.TrimSpace(targetURL) != "" && AllowedURL(targetURL, options.AllowedOrigins) {
		if err := session.Navigate(ctx, targetURL); err != nil {
			_ = session.Close()
			return err
		}
	}
	observed, _ := session.Observe(ctx, options.Goal)
	if observed.URL == "" {
		observed.URL = strings.TrimSpace(targetURL)
	}
	if !observed.LoginRequired && !observed.TOTPRequired && !observed.Challenge {
		observed.LoginRequired = loginRequired
		observed.Challenge = challenge
		if !observed.LoginRequired && !observed.Challenge {
			observed.Challenge = true
		}
	}
	promoter, ok := session.(interface{ PromoteResident(State) error })
	if !ok {
		_ = session.Close()
		return errors.New("browser session does not support resident promotion")
	}
	if err := promoter.PromoteResident(observed); err != nil {
		_ = session.Close()
		return err
	}
	return session.Close()
}

type PersistentStatus struct {
	AccountID     int64  `json:"account_id"`
	Profile       string `json:"profile"`
	Configured    bool   `json:"configured"`
	Resident      bool   `json:"resident"`
	Active        bool   `json:"active"`
	Alive         bool   `json:"alive"`
	Observed      bool   `json:"observed"`
	LoginRequired bool   `json:"login_required"`
	Challenge     bool   `json:"challenge"`
	Resumable     bool   `json:"resumable,omitempty"`
	State         string `json:"state,omitempty"`
	Reason        string `json:"reason,omitempty"`
	TargetURL     string `json:"target_url,omitempty"`
}

func isSessionAlive(session Session) bool {
	if live, ok := session.(interface{ Alive() bool }); ok {
		return live.Alive()
	}
	live, ok := session.(*rodSession)
	if !ok {
		return true
	}
	_, err := (proto.BrowserGetVersion{}).Call(live.browser)
	return err == nil
}

func (m *Manager) ResetPersistent(accountID int64) error {
	path, err := ProfilePath(m.config.DataDir, fmt.Sprintf("account:%d", accountID))
	if err != nil {
		return err
	}
	m.mu.Lock()
	if m.activeNormal[path] != nil || m.closing[path] != nil || m.unclosed[path] != nil || m.resetting[path] {
		m.mu.Unlock()
		return errors.New("账号浏览器会话正在使用")
	}
	entry := m.persistent[path]
	if entry != nil && entry.leased {
		m.mu.Unlock()
		return errors.New("持久化浏览器会话正在使用")
	}
	if m.resetting == nil {
		m.resetting = map[string]bool{}
	}
	m.resetting[path] = true
	if entry != nil {
		entry.leased = true
	}
	m.mu.Unlock()

	rollback := func() {
		m.mu.Lock()
		delete(m.resetting, path)
		if entry != nil && m.persistent[path] == entry {
			entry.leased = false
		}
		m.mu.Unlock()
	}
	if m.config.ClearResidentState != nil {
		if err := m.config.ClearResidentState(accountID); err != nil {
			rollback()
			return err
		}
	}

	m.mu.Lock()
	delete(m.resetting, path)
	delete(m.dormant, accountID)
	if entry != nil && m.persistent[path] == entry {
		delete(m.persistent, path)
		m.closing[path] = entry.session
	}
	m.mu.Unlock()
	if entry != nil {
		closeErr := entry.session.Close()
		m.mu.Lock()
		delete(m.closing, path)
		if closeErr != nil {
			m.unclosed[path] = entry.session
		}
		m.mu.Unlock()
		if closeErr != nil {
			return closeErr
		}
	}
	return os.RemoveAll(path)
}

func (m *Manager) Close() error {
	if m.stopReaper != nil {
		m.stopOnce.Do(func() { close(m.stopReaper) })
		<-m.reaperDone
	}
	m.mu.Lock()
	entries := make([]*persistentSession, 0, len(m.persistent))
	for _, entry := range m.persistent {
		entries = append(entries, entry)
	}
	m.persistent = map[string]*persistentSession{}
	m.dormant = map[int64]*dormantTakeover{}
	normals := make([]Session, 0, len(m.activeNormal))
	for _, sess := range m.activeNormal {
		normals = append(normals, sess)
	}
	m.activeNormal = map[string]Session{}
	unclosed := make([]io.Closer, 0, len(m.unclosed))
	for _, sess := range m.unclosed {
		unclosed = append(unclosed, sess)
	}
	m.unclosed = map[string]io.Closer{}
	m.mu.Unlock()
	var result error
	for _, entry := range entries {
		if closeErr := entry.session.Close(); closeErr != nil {
			result = errors.Join(result, closeErr)
		}
	}
	for _, sess := range normals {
		if closeErr := sess.Close(); closeErr != nil {
			result = errors.Join(result, closeErr)
		}
	}
	for _, sess := range unclosed {
		if closeErr := sess.Close(); closeErr != nil {
			result = errors.Join(result, closeErr)
		}
	}
	return result
}
