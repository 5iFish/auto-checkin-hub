package browser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/rand"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/browser/agentbrowser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

const defaultNavigateTimeout = 30 * time.Second

const maxResidentBrowsers = 1

type Config struct {
	DataDir string
	Binary  string
	CDPURL  string
	Headful bool
	// Stealth 控制是否移除 Chromium 的 enable-automation 默认标记，并关闭
	// AutomationControlled Blink feature；不改写浏览器原生 UA 或页面指纹。
	Stealth bool
	// AgentBrowserBin 指定 agent-browser CLI 路径；为空时读取 ACH_AGENT_BROWSER_BIN，默认 "agent-browser"。
	AgentBrowserBin string
	// AgentBrowserRunner 仅供单测注入 fake CLI，生产环境留空使用真实 agent-browser。
	AgentBrowserRunner agentbrowser.CommandRunner
	// AgentStepTimeout 控制单次 agent-browser 读取/快照/截图调用超时。
	AgentStepTimeout time.Duration
	// AgentActionTimeout 控制 click_ref/fill/press 等交互动作超时，元素失效时快速失败。
	AgentActionTimeout time.Duration
	// NavigateTimeout 控制页面导航与 WaitLoad 的单次子超时；默认 30s。
	NavigateTimeout        time.Duration
	PersistentAccountIDs   []int64
	AutoResidentAccountIDs []int64
	PersistResident        func(int64, bool) error
	LoadResidentState      func(int64) ([]byte, error)
	SaveResidentState      func(int64, []byte) error
	ClearResidentState     func(int64) error
}

type Manager struct {
	config          Config
	mu              sync.Mutex
	active          map[string]bool
	persistent      map[string]*persistentSession
	openPersistent  func(context.Context, OpenOptions) (Session, error)
	autoResidents   map[int64]bool
	sharedPool      *sharedBrowserPool
	poolFactory     func() (*sharedBrowserPool, error)
	poolOpen        func(context.Context, OpenOptions, *sharedBrowserPool) (Session, error)
	residentPending int
	maxResidents    int
}

type sharedBrowserPool struct {
	launcher    *launcher.Launcher
	endpoint    string
	profilePath string
	profileMu   sync.Mutex
	sessions    map[Session]bool
	starting    int
	closing     bool
	stop        func()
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
	lastUsed         time.Time
	profilePath      string
}

func NewManager(config Config) *Manager {
	if config.Binary == "" {
		config.Binary = os.Getenv("ACH_BROWSER_BIN")
	}
	if config.CDPURL == "" {
		config.CDPURL = os.Getenv("ACH_BROWSER_CDP_URL")
	}
	if config.AgentBrowserBin == "" {
		config.AgentBrowserBin = os.Getenv(agentbrowser.EnvBinary)
	}
	manager := &Manager{
		config:        config,
		active:        map[string]bool{},
		persistent:    map[string]*persistentSession{},
		autoResidents: map[int64]bool{},
		maxResidents:  maxResidentBrowsers,
	}
	for _, id := range config.AutoResidentAccountIDs {
		manager.autoResidents[id] = true
	}
	manager.openPersistent = manager.openFresh
	manager.poolFactory = manager.startSharedPool
	manager.poolOpen = func(ctx context.Context, options OpenOptions, pool *sharedBrowserPool) (Session, error) {
		opened, err := manager.openFreshEndpoint(ctx, options, pool.endpoint, true)
		if err != nil {
			return nil, err
		}
		session, ok := opened.(*rodSession)
		if !ok {
			_ = opened.Close()
			return nil, errors.New("shared browser returned an unsupported session")
		}
		session.pool = pool
		return session, nil
	}
	return manager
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

func newSharedPoolProfile(dataDir string) (string, error) {
	profilesDir := filepath.Join(dataDir, "profiles")
	if err := prepareProfileDirectory(profilesDir); err != nil {
		return "", err
	}
	path, err := os.MkdirTemp(profilesDir, "shared-pool-")
	if err != nil {
		return "", err
	}
	if err := prepareProfileDirectory(path); err != nil {
		_ = os.RemoveAll(path)
		return "", err
	}
	return path, nil
}

func (m *Manager) Open(ctx context.Context, options OpenOptions) (Session, error) {
	storagePlan, err := normalizeStorageInjection(options)
	if err != nil {
		return nil, err
	}
	if !m.persistentEnabled(options.AccountID) {
		if m.config.CDPURL != "" {
			session, err := m.openFresh(ctx, options)
			if err != nil {
				return nil, err
			}
			return &managedSession{Session: session, manager: m, options: options}, nil
		}
		return m.openPooled(ctx, options)
	}
	path, err := ProfilePath(m.config.DataDir, options.ProfileKey)
	if err != nil {
		return nil, err
	}
	fingerprint := proxyFingerprint(options.Proxy)
	var stale *persistentSession
	var evicted []*persistentSession
	m.mu.Lock()
	entry := m.persistent[path]
	if entry != nil {
		if entry.leased {
			m.mu.Unlock()
			return nil, errors.New("该持久化浏览器会话正在使用")
		}
		if entry.proxyFingerprint != fingerprint || !sameOrigins(entry.options.AllowedOrigins, options.AllowedOrigins) {
			delete(m.persistent, path)
			stale = entry
			entry = nil
		}
		if entry != nil && !isSessionAlive(entry.session) {
			delete(m.persistent, path)
			stale = entry
			entry = nil
		}
	}
	reused := entry != nil
	if entry == nil {
		evicted, err = m.reserveResidentSlotLocked()
		if err != nil {
			m.mu.Unlock()
			if stale != nil {
				m.retireEvictedResident(stale, false)
			}
			return nil, err
		}
		m.mu.Unlock()
		if stale != nil {
			m.retireEvictedResident(stale, false)
		}
		for _, candidate := range evicted {
			m.retireEvictedResident(candidate, true)
		}
		// A persistent browser must not inherit the job context: the solver ends
		// that context after each run, while the browser intentionally remains live.
		session, openErr := m.openPersistent(context.Background(), options)
		if openErr != nil {
			m.releaseReservedResidentSlot()
			return nil, openErr
		}
		if m.config.LoadResidentState != nil {
			state, loadErr := m.config.LoadResidentState(options.AccountID)
			if loadErr != nil {
				_ = session.Close()
				m.releaseReservedResidentSlot()
				return nil, loadErr
			}
			if len(state) != 0 {
				restorer, ok := session.(interface{ RestoreResidentState([]byte) error })
				if !ok {
					_ = session.Close()
					m.releaseReservedResidentSlot()
					return nil, errors.New("persistent browser cannot restore saved session state")
				}
				if restoreErr := restorer.RestoreResidentState(state); restoreErr != nil {
					_ = session.Close()
					m.releaseReservedResidentSlot()
					return nil, restoreErr
				}
			}
		}
		m.mu.Lock()
		if existing := m.persistent[path]; existing != nil {
			m.mu.Unlock()
			_ = session.Close()
			m.releaseReservedResidentSlot()
			return nil, errors.New("持久化浏览器会话并发初始化冲突")
		}
		entry = &persistentSession{session: session, options: options, profilePath: path, proxyFingerprint: fingerprint, accountID: options.AccountID, lastUsed: time.Now()}
		m.persistent[path] = entry
		m.residentPending--
	}
	entry.leased = true
	entry.lastUsed = time.Now()
	m.mu.Unlock()
	if reused {
		if rod, ok := entry.session.(*rodSession); ok {
			if configureErr := rod.configureStorageInjectionForOptions(storagePlan, options); configureErr != nil {
				m.mu.Lock()
				if current := m.persistent[path]; current == entry {
					current.leased = false
					current.lastUsed = time.Now()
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
	}
	return &persistentLease{Session: entry.session, report: func(state State) {
		if (state.LoginRequired || state.TOTPRequired) && m.config.ClearResidentState != nil {
			if err := m.config.ClearResidentState(options.AccountID); err != nil {
				log.Printf("browser resident_state_clear_failed account=%d reason=%v", options.AccountID, err)
			}
		}
		m.mu.Lock()
		if current := m.persistent[path]; current == entry {
			current.observed = true
			current.loginRequired = state.LoginRequired || state.TOTPRequired
			current.challenge = state.Challenge
			current.lastUsed = time.Now()
		}
		m.mu.Unlock()
	}, release: func() {
		m.mu.Lock()
		if current := m.persistent[path]; current == entry {
			current.leased = false
			current.lastUsed = time.Now()
		}
		m.mu.Unlock()
	}}, nil
}

// reserveResidentSlotLocked reserves capacity for one new resident browser.
// Caller must hold m.mu. Idle residents are evicted least-recently-used first
// so the live Chromium count never exceeds maxResidentBrowsers.
func (m *Manager) reserveResidentSlotLocked() ([]*persistentSession, error) {
	if m.residentPending < 0 {
		m.residentPending = 0
	}
	limit := m.maxResidents
	if limit <= 0 {
		limit = maxResidentBrowsers
	}
	needed := len(m.persistent) + m.residentPending - limit + 1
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
		if entry.leased {
			continue
		}
		candidates = append(candidates, candidate{path: path, entry: entry})
	}
	if len(candidates) < needed {
		return nil, errors.New("当前常驻浏览器正在使用，无法容纳新的常驻会话")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].entry.lastUsed.Equal(candidates[j].entry.lastUsed) {
			return candidates[i].path < candidates[j].path
		}
		return candidates[i].entry.lastUsed.Before(candidates[j].entry.lastUsed)
	})
	evicted := make([]*persistentSession, 0, needed)
	for i := 0; i < needed; i++ {
		delete(m.persistent, candidates[i].path)
		evicted = append(evicted, candidates[i].entry)
	}
	m.residentPending++
	return evicted, nil
}

func (m *Manager) releaseReservedResidentSlot() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseReservedResidentSlotLocked()
}

func (m *Manager) releaseReservedResidentSlotLocked() {
	if m.residentPending > 0 {
		m.residentPending--
	}
}

func (m *Manager) canonicalProfilePath(entry *persistentSession) string {
	if entry == nil {
		return ""
	}
	if entry.profilePath != "" {
		return entry.profilePath
	}
	path, err := ProfilePath(m.config.DataDir, entry.options.ProfileKey)
	if err != nil {
		return ""
	}
	return path
}

func (m *Manager) retireEvictedResident(entry *persistentSession, saveState bool) {
	if entry == nil {
		return
	}
	if saveState && m.config.SaveResidentState != nil {
		if capturer, ok := entry.session.(interface{ CaptureResidentState() ([]byte, error) }); ok {
			state, captureErr := capturer.CaptureResidentState()
			if captureErr != nil {
				log.Printf("browser resident_state_capture_failed account=%d reason=%v", entry.accountID, captureErr)
			} else if saveErr := m.config.SaveResidentState(entry.accountID, state); saveErr != nil {
				log.Printf("browser resident_state_save_failed account=%d reason=%v", entry.accountID, saveErr)
			}
		}
	}
	ownedProfile := ""
	if rod, ok := entry.session.(*rodSession); ok {
		ownedProfile = rod.takeOwnedProfile()
	}
	closeErr := entry.session.Close()
	if closeErr != nil {
		log.Printf("browser resident_close_failed account=%d reason=%v", entry.accountID, closeErr)
	}
	m.adoptOwnedProfile(entry, ownedProfile, closeErr)
}

func (m *Manager) adoptOwnedProfile(entry *persistentSession, ownedProfile string, closeErr error) {
	if ownedProfile == "" {
		return
	}
	if closeErr != nil {
		if rod, ok := entry.session.(*rodSession); !ok || rod.browserProcessAlive() {
			log.Printf("browser resident_profile_adopt_skipped account=%d profile=%s reason=close_failed", entry.accountID, filepath.Base(ownedProfile))
			return
		}
	}
	if err := adoptResidentProfile(ownedProfile, m.canonicalProfilePath(entry)); err != nil {
		log.Printf("browser resident_profile_adopt_failed account=%d profile=%s reason=%v", entry.accountID, filepath.Base(ownedProfile), err)
	}
}

// adoptResidentProfile moves a promoted shared-pool profile onto the account's
// stable profile path once its Chromium process has exited, so login state
// survives eviction and later runs reuse the same on-disk profile.
func adoptResidentProfile(owned, canonical string) error {
	if owned == "" || canonical == "" || filepath.Clean(owned) == filepath.Clean(canonical) {
		return nil
	}
	if err := prepareProfileDirectory(filepath.Dir(canonical)); err != nil {
		return err
	}
	backup := canonical + ".replaced"
	if err := os.RemoveAll(backup); err != nil {
		return err
	}
	movedExisting := false
	if _, err := os.Stat(canonical); err == nil {
		if err := os.Rename(canonical, backup); err != nil {
			return err
		}
		movedExisting = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(owned, canonical); err != nil {
		if movedExisting {
			_ = os.Rename(backup, canonical)
		}
		return err
	}
	if movedExisting {
		_ = os.RemoveAll(backup)
	}
	return nil
}

func (m *Manager) openPooled(ctx context.Context, options OpenOptions) (Session, error) {
	_, err := ProfilePath(m.config.DataDir, options.ProfileKey)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	pool := m.sharedPool
	if pool != nil && pool.launcher != nil && !launcherProcessExists(pool.launcher.PID()) {
		pool.closing = true
		m.sharedPool = nil
		stopSharedPool(pool)
		pool = nil
	}
	if pool != nil && pool.closing {
		pool = nil
	}
	if pool == nil {
		created, createErr := m.poolFactory()
		if createErr != nil {
			m.mu.Unlock()
			return nil, createErr
		}
		pool = created
		m.sharedPool = pool
	}
	pool.starting++
	m.mu.Unlock()

	opened, err := m.poolOpen(context.Background(), options, pool)
	if err != nil {
		m.mu.Lock()
		pool.starting--
		if m.sharedPool == pool && len(pool.sessions) == 0 && pool.starting == 0 {
			m.sharedPool = nil
			pool.closing = true
			stopSharedPool(pool)
		}
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Lock()
	pool.starting--
	if m.sharedPool != pool || pool.closing {
		m.mu.Unlock()
		_ = opened.Close()
		return nil, errors.New("shared browser pool changed during session initialization")
	}
	pool.sessions[opened] = true
	m.mu.Unlock()
	return &managedSession{Session: opened, manager: m, options: options, pool: pool}, nil
}

func (m *Manager) startSharedPool() (*sharedBrowserPool, error) {
	if m.config.CDPURL != "" {
		return nil, errors.New("ordinary shared browser pooling requires an owned local Chromium process")
	}
	bin := m.config.Binary
	if bin == "" {
		var found bool
		bin, found = launcher.LookPath()
		if !found {
			return nil, ErrUnavailable
		}
	} else if resolved, err := exec.LookPath(bin); err == nil {
		bin = resolved
	} else {
		return nil, ErrUnavailable
	}
	profile, err := newSharedPoolProfile(m.config.DataDir)
	if err != nil {
		return nil, err
	}
	cleanupProfile := func() {
		if removeErr := os.RemoveAll(profile); removeErr != nil {
			log.Printf("browser shared_pool_profile_cleanup_failed profile=%s reason=%v", filepath.Base(profile), removeErr)
		}
	}
	process := buildLauncher(context.Background(), bin, profile, m.config.Headful, m.config.Stealth, "")
	endpoint, err := process.Launch()
	if err != nil {
		log.Printf("browser shared_pool_start_failed profile=%s reason=%v", filepath.Base(profile), err)
		cleanupProfile()
		return nil, fmt.Errorf("start shared Chromium pool: %w", err)
	}
	resolved, err := resolveCDP(context.Background(), endpoint)
	if err != nil {
		log.Printf("browser shared_pool_connect_failed profile=%s reason=%v", filepath.Base(profile), err)
		process.Kill()
		waitForBrowserExit(process.PID(), 2*time.Second)
		cleanupProfile()
		return nil, err
	}
	return &sharedBrowserPool{launcher: process, endpoint: resolved, profilePath: profile, sessions: map[Session]bool{}, stop: process.Kill}, nil
}

type managedSession struct {
	Session
	manager  *Manager
	options  OpenOptions
	pool     *sharedBrowserPool
	mu       sync.Mutex
	resident bool
}

func (s *managedSession) PromoteResident(state State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resident {
		return nil
	}
	path, err := ProfilePath(s.manager.config.DataDir, s.options.ProfileKey)
	if err != nil {
		return err
	}
	fingerprint := proxyFingerprint(s.options.Proxy)
	s.manager.mu.Lock()
	if current := s.manager.persistent[path]; current != nil {
		if current.session == s.Session {
			s.resident = true
			current.lastUsed = time.Now()
			s.manager.mu.Unlock()
			return nil
		}
		s.manager.mu.Unlock()
		return errors.New("a different resident browser already exists for this profile")
	}
	evicted, err := s.manager.reserveResidentSlotLocked()
	if err != nil {
		s.manager.mu.Unlock()
		return err
	}
	s.manager.mu.Unlock()
	for _, candidate := range evicted {
		s.manager.retireEvictedResident(candidate, true)
	}
	s.manager.mu.Lock()
	if current := s.manager.persistent[path]; current != nil {
		s.manager.releaseReservedResidentSlotLocked()
		if current.session == s.Session {
			s.resident = true
			current.lastUsed = time.Now()
			s.manager.mu.Unlock()
			return nil
		}
		s.manager.mu.Unlock()
		return errors.New("a different resident browser already exists for this profile")
	}
	entry := &persistentSession{session: s.Session, options: s.options, profilePath: path, proxyFingerprint: fingerprint, accountID: s.options.AccountID, leased: true, observed: true, loginRequired: state.LoginRequired || state.TOTPRequired, challenge: state.Challenge, lastUsed: time.Now()}
	var drain []Session
	if s.pool != nil && s.manager.sharedPool == s.pool {
		s.pool.closing = true
		blockedSession, isRodSession := s.Session.(*rodSession)
		for other := range s.pool.sessions {
			if other != s.Session {
				drain = append(drain, other)
			}
		}
		s.manager.sharedPool = nil
		if isRodSession {
			blockedSession.pool = nil
			blockedSession.launcher = s.pool.launcher
			blockedSession.ownedProfilePath = s.pool.detachProfile()
		}
		s.pool = nil
	}
	s.manager.persistent[path] = entry
	s.manager.residentPending--
	delete(s.manager.active, path)
	s.manager.autoResidents[s.options.AccountID] = true
	s.resident = true
	s.manager.mu.Unlock()
	if s.manager.config.PersistResident != nil {
		if err := s.manager.config.PersistResident(s.options.AccountID, true); err != nil {
			log.Printf("browser resident_marker_persist_failed account=%d reason=%v", s.options.AccountID, err)
		}
	}
	for _, other := range drain {
		_ = other.Close()
	}
	return nil
}

func (s *managedSession) Close() error {
	s.mu.Lock()
	resident := s.resident
	s.mu.Unlock()
	if resident {
		path, err := ProfilePath(s.manager.config.DataDir, s.options.ProfileKey)
		if err == nil {
			s.manager.mu.Lock()
			if entry := s.manager.persistent[path]; entry != nil && entry.session == s.Session {
				entry.leased = false
				entry.lastUsed = time.Now()
			}
			s.manager.mu.Unlock()
		}
		return nil
	}
	if s.pool != nil {
		return s.manager.closePooledSession(s.pool, s.Session)
	}
	return s.Session.Close()
}

func (m *Manager) closePooledSession(pool *sharedBrowserPool, session Session) error {
	m.mu.Lock()
	delete(pool.sessions, session)
	last := len(pool.sessions) == 0 && pool.starting == 0 && m.sharedPool == pool
	if last {
		pool.closing = true
		m.sharedPool = nil
	}
	m.mu.Unlock()
	err := session.Close()
	if last {
		stopSharedPool(pool)
	}
	return err
}

func stopSharedPool(pool *sharedBrowserPool) {
	if pool.stop != nil {
		pool.stop()
	} else if pool.launcher != nil {
		pool.launcher.Kill()
	}
	if pool.launcher != nil && !waitForBrowserExit(pool.launcher.PID(), 2*time.Second) {
		log.Printf("browser shared_pool_exit_timeout profile=%s", pool.profileName())
		return
	}
	pool.cleanupProfile()
}

func (p *sharedBrowserPool) detachProfile() string {
	p.profileMu.Lock()
	defer p.profileMu.Unlock()
	path := p.profilePath
	p.profilePath = ""
	return path
}

func (p *sharedBrowserPool) cleanupProfile() {
	path := p.detachProfile()
	if path == "" {
		return
	}
	if err := os.RemoveAll(path); err != nil {
		log.Printf("browser shared_pool_profile_cleanup_failed profile=%s reason=%v", filepath.Base(path), err)
	}
}

func (p *sharedBrowserPool) profileName() string {
	p.profileMu.Lock()
	defer p.profileMu.Unlock()
	if p.profilePath == "" {
		return ""
	}
	return filepath.Base(p.profilePath)
}

func (m *Manager) persistentEnabled(accountID int64) bool {
	for _, id := range m.config.PersistentAccountIDs {
		if id == accountID {
			return true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.autoResidents[accountID]
}

type persistentLease struct {
	Session
	once    sync.Once
	release func()
	report  func(State)
}

func (l *persistentLease) Close() error            { l.once.Do(l.release); return nil }
func (l *persistentLease) ReportState(state State) { l.report(state) }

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
	statuses := make([]PersistentStatus, 0, len(m.config.PersistentAccountIDs))
	seen := map[int64]bool{}
	for path, entry := range m.persistent {
		alive := isSessionAlive(entry.session)
		statuses = append(statuses, PersistentStatus{AccountID: entry.accountID, Profile: filepath.Base(path), Configured: true, Resident: alive, Active: entry.leased, Alive: alive, Observed: entry.observed, LoginRequired: entry.loginRequired, Challenge: entry.challenge})
		seen[entry.accountID] = true
	}
	for id := range m.autoResidents {
		if !seen[id] {
			statuses = append(statuses, PersistentStatus{AccountID: id, Configured: true})
			seen[id] = true
		}
	}
	for _, id := range m.config.PersistentAccountIDs {
		if !seen[id] {
			statuses = append(statuses, PersistentStatus{AccountID: id, Configured: true})
		}
	}
	return statuses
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
	if !m.persistentEnabled(accountID) {
		return errors.New("账号未启用持久化浏览器")
	}
	path, err := ProfilePath(m.config.DataDir, fmt.Sprintf("account:%d", accountID))
	if err != nil {
		return err
	}
	m.mu.Lock()
	entry := m.persistent[path]
	if entry != nil && entry.leased {
		m.mu.Unlock()
		return errors.New("持久化浏览器会话正在使用")
	}
	if m.config.PersistResident != nil {
		if err := m.config.PersistResident(accountID, false); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	if m.config.ClearResidentState != nil {
		if err := m.config.ClearResidentState(accountID); err != nil {
			m.mu.Unlock()
			return err
		}
	}
	delete(m.autoResidents, accountID)
	if entry == nil {
		m.mu.Unlock()
		return os.RemoveAll(path)
	}
	delete(m.persistent, path)
	m.mu.Unlock()
	closeErr := entry.session.Close()
	if closeErr != nil {
		return closeErr
	}
	return os.RemoveAll(path)
}

func (m *Manager) Close() error {
	m.mu.Lock()
	entries := make([]*persistentSession, 0, len(m.persistent))
	for _, entry := range m.persistent {
		entries = append(entries, entry)
	}
	m.persistent = map[string]*persistentSession{}
	pool := m.sharedPool
	m.sharedPool = nil
	m.mu.Unlock()
	var result error
	for _, entry := range entries {
		ownedProfile := ""
		if rod, ok := entry.session.(*rodSession); ok {
			ownedProfile = rod.takeOwnedProfile()
		}
		closeErr := entry.session.Close()
		if closeErr != nil {
			result = errors.Join(result, closeErr)
		}
		m.adoptOwnedProfile(entry, ownedProfile, closeErr)
	}
	if pool != nil {
		for session := range pool.sessions {
			result = errors.Join(result, session.Close())
		}
		stopSharedPool(pool)
	}
	return result
}

func (m *Manager) openFresh(ctx context.Context, options OpenOptions) (Session, error) {
	return m.openFreshEndpoint(ctx, options, m.config.CDPURL, false)
}

func (m *Manager) openFreshEndpoint(ctx context.Context, options OpenOptions, cdpEndpoint string, ownedPool bool) (Session, error) {
	if len(options.AllowedOrigins) == 0 {
		return nil, errors.New("浏览器需要明确的授权来源白名单")
	}
	for _, origin := range options.AllowedOrigins {
		if _, err := Origin(origin); err != nil {
			return nil, err
		}
	}
	storagePlan, err := normalizeStorageInjection(options)
	if err != nil {
		return nil, err
	}
	path, err := ProfilePath(m.config.DataDir, options.ProfileKey)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.active[path] {
		m.mu.Unlock()
		return nil, errors.New("该 Profile 已有活动会话")
	}
	m.active[path] = true
	m.mu.Unlock()
	release := func() { m.mu.Lock(); delete(m.active, path); m.mu.Unlock() }
	if err := prepareProfileDirectory(path); err != nil {
		release()
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	var launch *launcher.Launcher
	var bridge *proxyBridge
	remote := cdpEndpoint != ""
	endpoint := cdpEndpoint
	fail := func() {
		cancel()
		if launch != nil {
			launch.Kill()
		}
		if bridge != nil {
			_ = bridge.Close()
		}
		release()
	}
	if !remote {
		// 上一个容器被重建后，Profile 里会残留指向旧容器主机名的 Chromium 锁，
		// 直接启动会被 Chromium 拒绝。仅在确认锁指向的主机与进程都不存在、且没有进程
		// 使用该 Profile 时清理，无法确认时保留锁。
		if report, cleaned, lockErr := CleanupStaleProfileLock(path); lockErr != nil {
			log.Printf("browser stale_lock_check_failed profile=%s reason=%v", filepath.Base(path), lockErr)
		} else if cleaned {
			log.Printf("browser stale_lock_removed profile=%s lock_target=%s reason=%s", filepath.Base(path), report.LockTarget, report.Reason)
		} else if report.LockTarget != "" {
			log.Printf("browser lock_retained profile=%s lock_target=%s reason=%s", filepath.Base(path), report.LockTarget, report.Reason)
		}
	}
	proxyURL := ""
	if options.Proxy != nil {
		parsed, e := url.Parse(strings.TrimSpace(options.Proxy.URL))
		scheme := ""
		if e == nil {
			scheme = strings.ToLower(parsed.Scheme)
		}
		if e != nil || parsed.Host == "" || parsed.User != nil || (scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h") {
			fail()
			return nil, errors.New("无效或包含明文凭据的代理 URL")
		}
		parsed.Scheme = scheme
		proxyURL = parsed.String()
		if (scheme == "socks5" || scheme == "socks5h") && (options.Proxy.Username != "" || options.Proxy.Password != "") {
			if remote && !ownedPool {
				fail()
				return nil, errors.New("远程 CDP 的认证 SOCKS5 代理需要在浏览器主机上配置桥接，禁止指向本机回环地址")
			}
			bridge, err = newSOCKSBridge(life, *options.Proxy)
			if err != nil {
				fail()
				return nil, err
			}
			proxyURL = bridge.URL()
		} else if scheme == "socks5h" {
			// Chromium --proxy-server recognizes socks5:// (and resolves hostnames remotely by default).
			parsed.Scheme = "socks5"
			proxyURL = parsed.String()
		}
	}
	if !remote {
		bin := m.config.Binary
		if bin == "" {
			var found bool
			bin, found = launcher.LookPath()
			if !found {
				fail()
				return nil, ErrUnavailable
			}
		} else if bin, err = exec.LookPath(bin); err != nil {
			fail()
			return nil, ErrUnavailable
		}
		launch = buildLauncher(life, bin, path, m.config.Headful, m.config.Stealth, proxyURL)
		endpoint, err = launch.Launch()
		if err != nil {
			if options.Proxy != nil {
				// 启动失败可能只是 Profile 锁或浏览器自身问题；只有探测确认代理本身不可达时
				// 才把它归为代理故障，避免误判后把代理标记为不健康。
				if probeErr := ProbeProxy(context.Background(), *options.Proxy, "", 10*time.Second); probeErr != nil {
					fail()
					return nil, fmt.Errorf("启动浏览器失败且代理不可达: %w", probeErr)
				}
			}
			fail()
			return nil, fmt.Errorf("启动浏览器失败: %w", err)
		}
	}
	if remote {
		endpoint, err = resolveCDP(life, endpoint)
		if err != nil {
			fail()
			return nil, err
		}
	}
	root := rod.New().NoDefaultDevice().Context(life).ControlURL(endpoint)
	if err := root.Connect(); err != nil {
		fail()
		return nil, fmt.Errorf("连接浏览器失败: %w", err)
	}
	b := root
	if remote {
		// 不接管远程默认 Profile，创建隔离 context；持久化由远端管理者负责。
		params := proto.TargetCreateBrowserContext{ProxyServer: proxyURL}
		res, e := params.Call(root)
		if e != nil {
			fail()
			return nil, e
		}
		copy := *root
		copy.BrowserContextID = res.BrowserContextID
		b = &copy
	}
	page, err := b.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		_ = b.Close()
		fail()
		return nil, err
	}
	if !remote {
		// 专用 Chromium 模式下关闭启动时默认生成的空闲 about:blank 标签页，
		// 确保该浏览器进程内仅存在当前任务唯一页面 target，避免 agent-browser 绑定歧义。
		closeOtherBlankTargets(b, page.TargetID)
	}
	if err = page.SetViewport(&proto.EmulationSetDeviceMetricsOverride{Width: 1280, Height: 900, DeviceScaleFactor: 1}); err != nil {
		_ = b.Close()
		fail()
		return nil, err
	}
	s := &rodSession{
		browser:            b,
		page:               page,
		launcher:           launch,
		bridge:             bridge,
		cancel:             cancel,
		release:            release,
		options:            options,
		goal:               options.Goal,
		random:             rand.New(rand.NewSource(time.Now().UnixNano())),
		cdpEndpoint:        endpoint,
		sharedCDP:          remote && !ownedPool,
		agentBin:           m.config.AgentBrowserBin,
		agentRunner:        m.config.AgentBrowserRunner,
		agentTimeout:       m.config.AgentStepTimeout,
		agentActionTimeout: m.config.AgentActionTimeout,
		navigateTimeout:    m.config.NavigateTimeout,
		viewportWidth:      1280,
		viewportHeight:     900,
		requestMethods:     map[proto.NetworkRequestID]string{},
		responses:          map[proto.NetworkRequestID]responseRecord{},
		pool:               nil,
	}
	if err := s.startRequestGuard(life, options.Proxy); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := (proto.NetworkEnable{}).Call(page); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.cleanStaleCookies(life); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.installStorageInjection(storagePlan); err != nil {
		_ = s.Close()
		return nil, err
	}
	go page.EachEvent(func(e *proto.PageFrameNavigated) {
		if e.Frame == nil || e.Frame.ID != page.FrameID {
			return
		}
		s.finishStorageInjectionForURL(e.Frame.URL)
	})()
	wait := page.EachEvent(func(e *proto.NetworkRequestWillBeSent) {
		if e.Type != proto.NetworkResourceTypeFetch && e.Type != proto.NetworkResourceTypeXHR {
			return
		}
		s.mu.Lock()
		if len(s.requestMethods) > 256 {
			s.requestMethods = map[proto.NetworkRequestID]string{}
		}
		s.requestMethods[e.RequestID] = strings.ToUpper(strings.TrimSpace(e.Request.Method))
		s.mu.Unlock()
	}, func(e *proto.NetworkResponseReceived) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if e.Type == proto.NetworkResourceTypeDocument && e.FrameID == page.FrameID {
			s.documentStatus = e.Response.Status
		}
		if !shouldCaptureActionNetworkEvidence(s.actionArmed, e.Type) {
			return
		}
		if e.Response.Status < 200 || e.Response.Status >= 300 || !AllowedURL(e.Response.URL, s.options.AllowedOrigins) {
			return
		}
		method := s.requestMethods[e.RequestID]
		isWriteMethod := method == "POST" || method == "PUT" || method == "PATCH"
		// 若配置了 ResponseURL，默认也只捕获非 GET（POST/PUT/PATCH），除非显式声明 AllowGETResponse；
		// 未配置时被动记录同源非 GET（POST/PUT/PATCH）响应供 Tier 1 保守判定。
		if s.goal.ResponseURL != "" {
			if !responseURLMatches(e.Response.URL, s.goal.ResponseURL) {
				return
			}
			if !isWriteMethod && !(s.goal.AllowGETResponse && method == "GET") {
				return
			}
		} else if !isWriteMethod {
			return
		}
		if len(s.responses) < 64 {
			s.responses[e.RequestID] = responseRecord{
				URL:        e.Response.URL,
				Method:     method,
				StatusCode: e.Response.Status,
			}
		}
	}, func(e *proto.NetworkLoadingFailed) {
		s.mu.Lock()
		delete(s.requestMethods, e.RequestID)
		delete(s.responses, e.RequestID)
		s.mu.Unlock()
	}, func(e *proto.NetworkLoadingFinished) {
		s.mu.Lock()
		rec, ok := s.responses[e.RequestID]
		goal := s.goal
		allowedOrigins := append([]string(nil), s.options.AllowedOrigins...)
		delete(s.requestMethods, e.RequestID)
		s.mu.Unlock()
		if !ok {
			return
		}
		defer func() { s.mu.Lock(); delete(s.responses, e.RequestID); s.mu.Unlock() }()
		if e.EncodedDataLength > maxNetworkEvidenceBytes {
			return
		}
		res, err := (proto.NetworkGetResponseBody{RequestID: e.RequestID}).Call(page)
		if err != nil || res.Base64Encoded || len(res.Body) > maxNetworkEvidenceBytes {
			return
		}
		ev := EvaluateNetworkResponse(goal, allowedOrigins, rec.Method, rec.URL, rec.StatusCode, []byte(res.Body))
		if ev.Matched {
			s.mu.Lock()
			if s.networkEvidence == nil || ev.Outcome == provider.CheckInOutcomeSucceeded {
				evCopy := ev
				s.networkEvidence = &evCopy
			}
			s.mu.Unlock()
		}
	})
	go wait()
	return s, nil
}

func shouldCaptureActionNetworkEvidence(actionArmed bool, resourceType proto.NetworkResourceType) bool {
	return actionArmed && (resourceType == proto.NetworkResourceTypeFetch || resourceType == proto.NetworkResourceTypeXHR)
}

func closeOtherBlankTargets(b *rod.Browser, keep proto.TargetTargetID) {
	targets, err := (proto.TargetGetTargets{}).Call(b)
	if err != nil || targets == nil {
		return
	}
	for _, info := range targets.TargetInfos {
		if b.BrowserContextID != "" && info.BrowserContextID != b.BrowserContextID {
			continue
		}
		if info.Type != "page" || info.TargetID == keep {
			continue
		}
		if info.URL == "" || info.URL == "about:blank" || strings.HasPrefix(info.URL, "chrome://newtab") {
			_, _ = (proto.TargetCloseTarget{TargetID: info.TargetID}).Call(b)
		}
	}
}

type responseRecord struct {
	URL        string
	Method     string
	StatusCode int
}

type rodSession struct {
	// opMu 严格串行化 Rod 准备/观测/遮罩操作与 agent-browser 执行阶段，禁止并发操作同一页面。
	opMu               sync.Mutex
	browser            *rod.Browser
	page               *rod.Page
	launcher           *launcher.Launcher
	bridge             *proxyBridge
	cancel             context.CancelFunc
	release            func()
	once               sync.Once
	options            OpenOptions
	random             *rand.Rand
	cdpEndpoint        string
	sharedCDP          bool
	pool               *sharedBrowserPool
	ownedProfilePath   string
	agentBin           string
	agentRunner        agentbrowser.CommandRunner
	agentTimeout       time.Duration
	agentActionTimeout time.Duration
	navigateTimeout    time.Duration
	agent              *agentbrowser.Client
	viewportWidth      int
	viewportHeight     int
	mu                 sync.Mutex
	goal               Goal
	requestMethods     map[proto.NetworkRequestID]string
	responses          map[proto.NetworkRequestID]responseRecord
	networkEvidence    *NetworkEvidence
	documentStatus     int
	actionArmed        bool
	storageMu          sync.Mutex
	storageInjection   *storageInjectionState
	injectionPlan      storageInjectionPlan
}

var _ DOMStateCapturer = (*rodSession)(nil)

func (s *rodSession) startRequestGuard(ctx context.Context, proxy *Proxy) error {
	p := s.page.Context(ctx)
	withAuth := proxy != nil && !isSOCKSProxyURL(proxy.URL) && (proxy.Username != "" || proxy.Password != "")
	patterns := []*proto.FetchRequestPattern{{ResourceType: proto.NetworkResourceTypeDocument}}
	if withAuth {
		patterns = nil
	}
	if err := (proto.FetchEnable{HandleAuthRequests: withAuth, Patterns: patterns}).Call(p); err != nil {
		return err
	}
	authAttempts := map[proto.FetchRequestID]int{}
	wait := p.EachEvent(func(e *proto.FetchRequestPaused) {
		// 在请求发出前拦截主标签页越界跳转，防止 307/308 携带登录表单跨源重放。
		allowedOrigins := s.currentOptions().AllowedOrigins
		allowedOrigins = append([]string(nil), allowedOrigins...)
		if e.ResourceType == proto.NetworkResourceTypeDocument && e.FrameID == s.page.FrameID && !AllowedURL(e.Request.URL, allowedOrigins) {
			_ = (proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonBlockedByClient}).Call(p)
			return
		}
		// OAuth code 由 HTTP Provider 使用原 state/PKCE 兑换，浏览器只捕获回调，不能先请求一次。
		goal := s.currentGoal()
		if goal.Kind == "oauth" && e.ResourceType == proto.NetworkResourceTypeDocument && e.FrameID == s.page.FrameID {
			current, err := url.Parse(e.Request.URL)
			expected, expectedErr := url.Parse(goal.CallbackURL)
			if err == nil && expectedErr == nil && current.Scheme == expected.Scheme && current.Host == expected.Host && current.Path == expected.Path && current.Query().Get("state") == goal.OAuthState && current.Query().Get("code") != "" && current.Query().Get("error") == "" {
				_ = (proto.FetchFulfillRequest{
					RequestID:       e.RequestID,
					ResponseCode:    200,
					ResponseHeaders: []*proto.FetchHeaderEntry{{Name: "Content-Type", Value: "text/html; charset=utf-8"}},
					Body:            []byte("<!doctype html><html><body>ok</body></html>"),
				}).Call(p)
				return
			}
		}
		_ = (proto.FetchContinueRequest{RequestID: e.RequestID}).Call(p)
	}, func(e *proto.FetchAuthRequired) {
		auth := &proto.FetchAuthChallengeResponse{Response: proto.FetchAuthChallengeResponseResponseCancelAuth}
		if withAuth && e.AuthChallenge.Source == proto.FetchAuthChallengeSourceProxy && authAttempts[e.RequestID] == 0 {
			authAttempts[e.RequestID]++
			auth.Response = proto.FetchAuthChallengeResponseResponseProvideCredentials
			auth.Username = proxy.Username
			auth.Password = proxy.Password
		}
		_ = (proto.FetchContinueWithAuth{RequestID: e.RequestID, AuthChallengeResponse: auth}).Call(p)
	})
	go wait()
	return nil
}

func (s *rodSession) resetObservedPageEvidence() {
	s.mu.Lock()
	s.documentStatus = 0
	s.actionArmed = false
	s.networkEvidence = nil
	s.responses = make(map[proto.NetworkRequestID]responseRecord)
	s.requestMethods = make(map[proto.NetworkRequestID]string)
	s.mu.Unlock()
}

func (s *rodSession) currentGoal() Goal {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goal
}

func (s *rodSession) currentAllowedOrigins() []string {
	options := s.currentOptions()
	return append([]string(nil), options.AllowedOrigins...)
}

func (s *rodSession) currentOptions() OpenOptions {
	s.mu.Lock()
	defer s.mu.Unlock()
	options := s.options
	options.AllowedOrigins = append([]string(nil), options.AllowedOrigins...)
	options.SensitiveValues = append([]string(nil), options.SensitiveValues...)
	options.LocalStorage = append([]StorageValue(nil), options.LocalStorage...)
	options.SessionStorage = append([]StorageValue(nil), options.SessionStorage...)
	return options
}

func (s *rodSession) Navigate(ctx context.Context, raw string) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if !AllowedURL(raw, s.options.AllowedOrigins) {
		return errors.New("浏览器导航超出授权来源")
	}
	s.resetObservedPageEvidence()
	if s.agent != nil {
		s.agent.InvalidateRefs()
	}
	navTimeout := s.navigateTimeout
	if navTimeout <= 0 {
		navTimeout = defaultNavigateTimeout
	}
	navCtx, navCancel := context.WithTimeout(ctx, navTimeout)
	defer navCancel()
	p := s.page.Context(navCtx)
	if err := p.Navigate(raw); err != nil {
		return err
	}
	if err := p.WaitLoad(); err != nil {
		// 仅在独立导航子超时且父 ctx 未取消时检查 readyState；若 DOM 已 interactive/complete 则放行至 Observe。
		if ctx.Err() == nil && errors.Is(navCtx.Err(), context.DeadlineExceeded) {
			readyCtx, readyCancel := context.WithTimeout(ctx, 2*time.Second)
			readyRes, evalErr := s.page.Context(readyCtx).Eval(`() => document.readyState || ""`)
			readyCancel()
			if evalErr == nil {
				readyState := strings.TrimSpace(readyRes.Value.Str())
				if readyState == "interactive" || readyState == "complete" {
					origin, _ := Origin(raw)
					log.Printf("browser navigate WaitLoad timed out after %s on %s with readyState=%s; proceeding to observe", navTimeout, origin, readyState)
					if err := s.authorized(ctx); err != nil {
						return err
					}
					return s.finishStorageInjection(ctx)
				}
			}
		}
		return err
	}
	if err := s.authorized(ctx); err != nil {
		return err
	}
	return s.finishStorageInjection(ctx)
}

func (s *rodSession) authorized(ctx context.Context) error {
	_, err := s.authorizedURL(ctx)
	return err
}

func (s *rodSession) authorizedURL(ctx context.Context) (string, error) {
	info, err := s.page.Context(ctx).Info()
	if err != nil {
		return "", err
	}
	if !AllowedURL(info.URL, s.options.AllowedOrigins) {
		return "", errors.New("当前页面超出授权来源")
	}
	return info.URL, nil
}

func (s *rodSession) cleanStaleCookies(ctx context.Context) error {
	p := s.page.Context(ctx)
	existing, err := p.Cookies(s.options.AllowedOrigins)
	if err != nil {
		return err
	}
	for _, c := range existing {
		candidate := Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly}
		if !ShouldCleanProfileCookie(candidate) {
			continue
		}
		if err := (proto.NetworkDeleteCookies{Name: c.Name, Domain: c.Domain, Path: c.Path}).Call(p); err != nil {
			return err
		}
	}
	return nil
}

func (s *rodSession) SetCookies(ctx context.Context, cookies []Cookie) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.cleanStaleCookies(ctx); err != nil {
		return err
	}
	if len(cookies) == 0 {
		return nil
	}
	p := s.page.Context(ctx)
	params := make([]*proto.NetworkCookieParam, 0, len(cookies))
	for _, c := range cookies {
		host := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		allowed := false
		for _, origin := range s.options.AllowedOrigins {
			u, _ := url.Parse(origin)
			if u != nil {
				originHost := strings.ToLower(u.Hostname())
				if originHost == host || strings.HasSuffix(originHost, "."+host) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return errors.New("Cookie 域超出授权来源")
		}
		// Prevent duplicate host-only vs .domain cf_clearance shadowing when replaying domain cookies.
		if strings.EqualFold(c.Name, "cf_clearance") && strings.HasPrefix(c.Domain, ".") && c.HTTPOnly {
			for _, origin := range s.options.AllowedOrigins {
				u, _ := url.Parse(origin)
				if u != nil {
					originHost := strings.ToLower(u.Hostname())
					if originHost == host || strings.HasSuffix(originHost, "."+host) {
						_ = (proto.NetworkDeleteCookies{Name: c.Name, Domain: originHost, Path: "/"}).Call(p)
					}
				}
			}
		}
		param := &proto.NetworkCookieParam{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly}
		if param.Path == "" {
			param.Path = "/"
		}
		if !c.Expires.IsZero() {
			param.Expires = proto.TimeSinceEpoch(float64(c.Expires.Unix()))
		}
		params = append(params, param)
	}
	return p.SetCookies(params)
}

func (s *rodSession) Observe(ctx context.Context, goal Goal) (State, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.authorized(ctx); err != nil {
		return State{}, err
	}
	s.mu.Lock()
	s.goal = goal
	var netEv *NetworkEvidence
	if s.networkEvidence != nil {
		copied := *s.networkEvidence
		netEv = &copied
	}
	documentStatus := s.documentStatus
	s.mu.Unlock()
	result, err := s.page.Context(ctx).Eval(inspectScript, goal)
	if err != nil {
		return State{}, err
	}
	var inspected struct {
		State
		Title       string `json:"Title"`
		BodySnippet string `json:"BodySnippet"`
	}
	if err = json.Unmarshal([]byte(result.Value.JSON("", "")), &inspected); err != nil {
		return State{}, err
	}
	state := inspected.State
	state.DocumentStatus = documentStatus
	if looksLikeWAFInterstitial(inspected.Title, inspected.BodySnippet) {
		state.Challenge = true
	}
	state.PageObserved = isPageObserved(state, inspected.Title, inspected.BodySnippet)
	if goal.Kind == "oauth" {
		state.Completed = false
	}
	if goal.CallbackURL != "" {
		current, _ := url.Parse(state.URL)
		target, e := url.Parse(goal.CallbackURL)
		if e == nil && current != nil && current.Scheme == target.Scheme && current.Host == target.Host && current.Path == target.Path {
			values := current.Query()
			if goal.OAuthState != "" && values.Get("state") == goal.OAuthState && values.Get("error") == "" {
				state.Code = values.Get("code")
				state.Completed = state.Code != ""
			}
		}
	}
	if goal.Kind == "browser_action" {
		state.Completed = false
		if netEv != nil && netEv.Matched {
			state.Completed = true
			state.Outcome = netEv.Outcome
			state.EvidenceLevel = provider.EvidenceNetwork
			state.EvidenceSummary = netEv.Summary
			state.NetworkEvidence = netEv
		}
	}
	if goal.Kind == "waf" || goal.Kind == "turnstile" {
		// A page observation or a challenge token does not confirm business success.
		state.Completed = false
	}
	state = MarkAuthenticationComplete(state, goal)
	if state.Completed && AllowedURL(state.URL, []string{goal.SessionOrigin}) {
		// 只读取本地明确配置的单个存储键，绝不枚举存储或把 Token 发送给模型。
		state.SiteToken = s.readSessionTokenLocked(ctx, goal)
	}
	return state, nil
}

func (s *rodSession) readSessionTokenLocked(ctx context.Context, goal Goal) string {
	keys := []struct {
		storage string
		key     string
	}{
		{"sessionStorage", strings.TrimSpace(goal.SessionStorageTokenKey)},
		{"localStorage", strings.TrimSpace(goal.SessionTokenKey)},
	}
	for _, item := range keys {
		if item.key == "" {
			continue
		}
		value, err := s.page.Context(ctx).Eval(`(storage, key) => {
  const target = window[storage];
  return target ? target.getItem(key) || '' : '';
}`, item.storage, item.key)
		if err != nil || value.Value.Nil() {
			continue
		}
		if token := strings.TrimSpace(value.Value.Str()); token != "" {
			return token
		}
	}
	return ""
}

func (s *rodSession) inspectTakeoverPage(ctx context.Context, goal Goal) (State, string, string, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if _, err := s.authorizedURL(ctx); err != nil {
		return State{}, "", "", err
	}
	result, err := s.page.Context(ctx).Eval(inspectScript, goal)
	if err != nil {
		return State{}, "", "", err
	}
	var inspected struct {
		State
		Title       string `json:"Title"`
		BodySnippet string `json:"BodySnippet"`
	}
	if err := json.Unmarshal([]byte(result.Value.JSON("", "")), &inspected); err != nil {
		return State{}, "", "", err
	}
	s.mu.Lock()
	inspected.DocumentStatus = s.documentStatus
	s.mu.Unlock()
	if looksLikeWAFInterstitial(inspected.Title, inspected.BodySnippet) {
		inspected.Challenge = true
	}
	inspected.PageObserved = isPageObserved(inspected.State, inspected.Title, inspected.BodySnippet)
	return inspected.State, inspected.Title, inspected.BodySnippet, nil
}

// MarkAuthenticationComplete checks the current document against a submitted login.
// A form can disappear temporarily while a same-route request is still in flight.
func MarkAuthenticationComplete(state State, goal Goal) State {
	if goal.Kind != "login" && goal.Kind != "totp" {
		return state
	}
	if !state.Ready || state.DocumentStatus < 200 || state.DocumentStatus >= 300 || state.Challenge || state.LoginRequired || state.TOTPRequired {
		state.Completed = false
		return state
	}
	if goal.SuccessSelector != "" {
		return state
	}
	state.Completed = false
	if goal.AuthSubmittedURL == "" || !state.PageObserved || !AllowedURL(state.URL, []string{goal.SessionOrigin}) {
		return state
	}
	from, err := url.Parse(goal.AuthSubmittedURL)
	to, toErr := url.Parse(state.URL)
	if err == nil && toErr == nil && strings.EqualFold(from.Scheme, to.Scheme) && strings.EqualFold(from.Host, to.Host) &&
		strings.TrimRight(from.Path, "/") != strings.TrimRight(to.Path, "/") {
		state.Completed = true
	}
	return state
}

func looksLikeWAFInterstitial(title, bodySnippet string) bool {
	lowerTitle := strings.ToLower(strings.TrimSpace(title))
	for _, marker := range []string{
		"just a moment", "attention required", "checking your browser", "verify you are human",
		"verifying you are human", "security check", "access denied", "ddos protection", "bot check",
		"human verification", "人机验证", "安全验证", "正在验证", "防火墙拦截", "访问受限",
	} {
		if strings.Contains(lowerTitle, marker) {
			return true
		}
	}
	trimmedBody := strings.TrimSpace(bodySnippet)
	if trimmedBody == "" {
		return false
	}
	lowerBody := strings.ToLower(trimmedBody)
	for _, marker := range []string{
		"just a moment", "checking your browser", "verify you are human", "verifying you are human",
		"please verify you are a human", "complete the security check", "enable javascript and cookies to continue",
		"请完成人机验证", "请完成安全验证", "正在验证您的浏览器", "请拖动滑块完成验证", "点击下方验证",
		"行为验证", "人机身份验证", "防火墙已拦截", "aliyun_waf", "acw_sc__v2",
		"cf_app_waf",
	} {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func isPageObserved(state State, title, bodySnippet string) bool {
	return state.Ready && state.DocumentStatus >= 200 && state.DocumentStatus < 300 &&
		(strings.TrimSpace(title) != "" || strings.TrimSpace(bodySnippet) != "") &&
		!state.Challenge && !state.LoginRequired && !state.TOTPRequired
}

func ParseMarks(data []byte) ([]llm.ElementMark, error) {
	var marks []llm.ElementMark
	if err := json.Unmarshal(data, &marks); err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	for _, m := range marks {
		if m.ID < 1 || seen[m.ID] || m.Width <= 0 || m.Height <= 0 || m.X < 0 || m.Y < 0 {
			return nil, errors.New("无效的 SoM 元素范围")
		}
		seen[m.ID] = true
	}
	return marks, nil
}

func (s *rodSession) collectRedactionSecretsLocked(ctx context.Context) []string {
	s.mu.Lock()
	options := s.options
	s.mu.Unlock()
	secrets := append([]string(nil), options.SensitiveValues...)
	secrets = append(secrets, s.storageRedactionSecretsLocked()...)
	cookies, err := s.cookiesLocked(ctx, options.AllowedOrigins)
	if err == nil {
		for _, cookie := range cookies {
			if ShouldRedactCookieValue(cookie.Value) {
				secrets = append(secrets, cookie.Value)
			}
		}
	}
	return secrets
}

func (s *rodSession) ensureAgentBrowserLocked(ctx context.Context) (*agentbrowser.Client, error) {
	if s.agent != nil {
		return s.agent, nil
	}
	if s.sharedCDP {
		return nil, agentbrowser.ErrSharedCDPUnsupported
	}
	info, err := s.page.Context(ctx).Info()
	if err != nil {
		return nil, fmt.Errorf("读取专用浏览器页面信息失败: %w", err)
	}
	if !AllowedURL(info.URL, s.options.AllowedOrigins) {
		return nil, agentbrowser.ErrOriginViolation
	}
	// 再次确认专用 Chromium 中无多余空标签页干扰绑定。
	closeOtherBlankTargets(s.browser, s.page.TargetID)

	client, err := agentbrowser.Attach(ctx, agentbrowser.AttachConfig{
		Binary:           s.agentBin,
		CDPEndpoint:      s.cdpEndpoint,
		SharedCDP:        s.sharedCDP,
		ExpectedTargetID: string(s.page.TargetID),
		RequireTargetID:  s.pool != nil,
		ExpectedURL:      info.URL,
		AllowedOrigins:   s.options.AllowedOrigins,
		SensitiveValues: func() []string {
			secretCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return s.collectRedactionSecretsLocked(secretCtx)
		},
		StepTimeout:   s.agentTimeout,
		ActionTimeout: s.agentActionTimeout,
		Runner:        s.agentRunner,
	})
	if err != nil {
		return nil, err
	}
	s.agent = client
	return client, nil
}

// Snapshot 严格通过 agent-browser 获取交互式 accessibility tree（snapshot -i）与
// 脱敏截图，绝不绕过 agent-browser 或向 VLM 暴露敏感输入/Cookie/iframe 内容。
func (s *rodSession) Snapshot(ctx context.Context) (Snapshot, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.sharedCDP {
		return Snapshot{}, agentbrowser.ErrSharedCDPUnsupported
	}
	verifiedURL, err := s.authorizedURL(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	ab, err := s.ensureAgentBrowserLocked(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	// 单次串行 Snapshot 步骤中先由 agent-browser 校验一次绑定页面 URL（fail-closed），
	// 后续同一 opMu 锁内的 snapshot/get text/is visible/screenshot 复用该已校验 URL，
	// 避免单步重复派生 3-4 个 `agent-browser get url` 子进程。
	stepURL, err := ab.CurrentURL(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if !AllowedURL(stepURL, s.options.AllowedOrigins) {
		return Snapshot{}, agentbrowser.ErrOriginViolation
	}
	if stepOrigin, errA := Origin(stepURL); errA != nil {
		return Snapshot{}, agentbrowser.ErrOriginViolation
	} else if rodOrigin, errB := Origin(verifiedURL); errB == nil && stepOrigin != rodOrigin {
		return Snapshot{}, agentbrowser.ErrTargetBindingFailed
	}

	snap, err := ab.SnapshotWithVerifiedURL(ctx, stepURL)
	if err != nil {
		return Snapshot{}, err
	}

	s.mu.Lock()
	goal := s.goal
	s.mu.Unlock()

	var domState *DOMSnapshot
	if goal.Kind == "browser_action" {
		domState = s.buildDOMSnapshotLocked(ctx, ab, snap, goal, stepURL)
	}

	// 截图前先注入本地隐私遮罩层（遮罩 input/textarea/contenteditable/TokenSelector/跨源iframe/敏感文本；
	// 严格同源且位于 AllowedOrigins 内的非认证 iframe 递归内部遮罩），
	// 再通过统一 agent-browser screenshot 获取截图，结束后立即移除遮罩层。
	secrets := s.collectRedactionSecretsLocked(ctx)
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = s.page.Context(cleanup).Eval(clearOverlayScript)
	}()
	p := s.page.Context(ctx)
	if _, err := p.Eval(maskOverlayScript, secrets, goal.TokenSelector, s.options.AllowedOrigins); err != nil {
		return Snapshot{}, err
	}

	img, width, height, err := ab.ScreenshotWithVerifiedURL(ctx, stepURL)
	if err != nil {
		return Snapshot{}, err
	}
	if width > 0 && height > 0 {
		s.viewportWidth = width
		s.viewportHeight = height
	}
	refs := make([]llm.SnapshotRef, 0, len(snap.OrderedRefs))
	for _, r := range snap.OrderedRefs {
		refs = append(refs, llm.SnapshotRef{
			ID:       r.ID,
			Role:     r.Role,
			Name:     r.Name,
			Disabled: r.Disabled,
			Checked:  r.Checked,
		})
	}
	return Snapshot{
		Image:          img,
		MIMEType:       "image/png",
		Engine:         agentbrowser.EngineName,
		Generation:     snap.Generation,
		Refs:           refs,
		SanitizedTree:  snap.SanitizedTree,
		UntrustedBlock: snap.UntrustedBlock,
		DOMState:       domState,
		Width:          s.viewportWidth,
		Height:         s.viewportHeight,
	}, nil
}

// CaptureDOMState 通过 agent-browser 采集本地脱敏页面状态用于 Tier 2 证据复核，不触发截图或 VLM 调用。
func (s *rodSession) CaptureDOMState(ctx context.Context, goal Goal) (*DOMSnapshot, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.sharedCDP {
		return nil, agentbrowser.ErrSharedCDPUnsupported
	}
	verifiedURL, err := s.authorizedURL(ctx)
	if err != nil {
		return nil, err
	}
	ab, err := s.ensureAgentBrowserLocked(ctx)
	if err != nil {
		return nil, err
	}
	stepURL, err := ab.CurrentURL(ctx)
	if err != nil {
		return nil, err
	}
	if !AllowedURL(stepURL, s.options.AllowedOrigins) {
		return nil, agentbrowser.ErrOriginViolation
	}
	if stepOrigin, errA := Origin(stepURL); errA != nil {
		return nil, agentbrowser.ErrOriginViolation
	} else if rodOrigin, errB := Origin(verifiedURL); errB == nil && stepOrigin != rodOrigin {
		return nil, agentbrowser.ErrTargetBindingFailed
	}
	snap, err := ab.SnapshotWithVerifiedURL(ctx, stepURL)
	if err != nil {
		return nil, err
	}
	return s.buildDOMSnapshotLocked(ctx, ab, snap, goal, stepURL), nil
}

func (s *rodSession) buildDOMSnapshotLocked(ctx context.Context, ab *agentbrowser.Client, snap agentbrowser.SnapshotResult, goal Goal, verifiedURL string) *DOMSnapshot {
	bodyText, pageTextErr := ab.PageTextWithVerifiedURL(ctx, verifiedURL)
	if pageTextErr != nil {
		category := "page_text_failed"
		var abErr *agentbrowser.Error
		if errors.As(pageTextErr, &abErr) && abErr.Category != "" {
			category = string(abErr.Category)
		} else if errors.Is(pageTextErr, context.DeadlineExceeded) {
			category = "page_text_timeout"
		} else if errors.Is(pageTextErr, context.Canceled) {
			category = "page_text_canceled"
		}
		origin, _ := Origin(snap.URL)
		log.Printf("browser dom_snapshot page_text unavailable origin=%s category=%s", origin, category)
	}
	if frameText := s.collectSameOriginFrameTextLocked(ctx); frameText != "" {
		if strings.TrimSpace(bodyText) == "" {
			bodyText = frameText
		} else {
			bodyText = bodyText + "\n" + frameText
		}
	}
	successMatched := false
	alreadyMatched := false
	if strings.TrimSpace(goal.SuccessSelector) != "" {
		if visible, err := ab.SelectorVisibleWithVerifiedURL(ctx, goal.SuccessSelector, verifiedURL); err == nil {
			successMatched = visible
		}
		if !successMatched {
			successMatched = s.sameOriginFrameSelectorVisibleLocked(ctx, goal.SuccessSelector)
		}
	}
	if strings.TrimSpace(goal.AlreadySelector) != "" {
		if visible, err := ab.SelectorVisibleWithVerifiedURL(ctx, goal.AlreadySelector, verifiedURL); err == nil {
			alreadyMatched = visible
		}
		if !alreadyMatched {
			alreadyMatched = s.sameOriginFrameSelectorVisibleLocked(ctx, goal.AlreadySelector)
		}
	}
	return &DOMSnapshot{
		URL:                    snap.URL,
		Refs:                   ConvertAgentRefs(snap.OrderedRefs),
		BodyText:               bodyText,
		Timezone:               goal.Timezone,
		CapturedAt:             time.Now().UTC(),
		SuccessSelectorMatched: successMatched,
		AlreadySelectorMatched: alreadyMatched,
	}
}

func (s *rodSession) collectSameOriginFrameTextLocked(ctx context.Context) string {
	if s.page == nil {
		return ""
	}
	evalCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := s.page.Context(evalCtx).Eval(sameOriginFrameTextScript, s.options.AllowedOrigins)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(res.Value.Str())
}

func (s *rodSession) sameOriginFrameSelectorVisibleLocked(ctx context.Context, selector string) bool {
	if s.page == nil || strings.TrimSpace(selector) == "" {
		return false
	}
	evalCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := s.page.Context(evalCtx).Eval(sameOriginFrameSelectorVisibleScript, strings.TrimSpace(selector), s.options.AllowedOrigins)
	if err != nil {
		return false
	}
	return res.Value.Bool()
}

func shouldArmNetworkCapture(d llm.Decision) bool {
	switch d.Action {
	case llm.ActionClickRef, llm.ActionClick, llm.ActionDrag:
		return true
	case llm.ActionPress:
		return d.Key == "Enter" || d.Key == "Space"
	default:
		return false
	}
}

// Execute 将大模型决策统一路由到 agent-browser 适配层执行，不存在任何 Rod 点击/输入旁路。
func (s *rodSession) Execute(ctx context.Context, d llm.Decision) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.sharedCDP {
		return agentbrowser.ErrSharedCDPUnsupported
	}
	if err := d.Validate(); err != nil {
		return err
	}
	if err := s.authorized(ctx); err != nil {
		return err
	}
	ab, err := s.ensureAgentBrowserLocked(ctx)
	if err != nil {
		return err
	}
	if shouldArmNetworkCapture(d) {
		s.mu.Lock()
		s.actionArmed = true
		s.mu.Unlock()
	}

	var action agentbrowser.Action
	switch d.Action {
	case llm.ActionClickRef:
		action = agentbrowser.Action{Kind: agentbrowser.ActionClickRef, Ref: d.Ref}
	case llm.ActionClick:
		action = agentbrowser.Action{
			Kind:           agentbrowser.ActionClick,
			X:              d.X,
			Y:              d.Y,
			ViewportWidth:  s.viewportWidth,
			ViewportHeight: s.viewportHeight,
		}
	case llm.ActionDrag:
		path := BezierPath(Point{float64(d.X), float64(d.Y)}, Point{float64(d.X2), float64(d.Y2)}, 8, s.random)
		waypoints := make([][2]int, 0, len(path))
		for _, pt := range path {
			waypoints = append(waypoints, [2]int{int(math.Round(pt.X)), int(math.Round(pt.Y))})
		}
		action = agentbrowser.Action{
			Kind:           agentbrowser.ActionDrag,
			X:              d.X,
			Y:              d.Y,
			X2:             d.X2,
			Y2:             d.Y2,
			Waypoints:      waypoints,
			ViewportWidth:  s.viewportWidth,
			ViewportHeight: s.viewportHeight,
		}
	case llm.ActionScroll:
		action = agentbrowser.Action{Kind: agentbrowser.ActionScroll, Direction: d.Direction, Pixels: d.Pixels}
	case llm.ActionPress:
		action = agentbrowser.Action{Kind: agentbrowser.ActionPress, Key: d.Key}
	case llm.ActionWait:
		action = agentbrowser.Action{Kind: agentbrowser.ActionWait, WaitMS: d.WaitMS}
	case llm.ActionFill, llm.ActionType:
		if strings.TrimSpace(d.Ref) == "" {
			return agentbrowser.ErrActionForbidden
		}
		// 本地策略：仅允许通过有效非敏感 @eN ref 填写非敏感普通文本，凭据绝不走模型填写。
		action = agentbrowser.Action{
			Kind:     agentbrowser.ActionFill,
			Ref:      d.Ref,
			Text:     d.Text,
			Approved: true,
		}
	case llm.ActionClickMark:
		return agentbrowser.ErrActionForbidden
	default:
		return agentbrowser.ErrActionForbidden
	}
	return ab.Execute(ctx, action)
}

func (s *rodSession) FillLogin(ctx context.Context, input LoginInput) (bool, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if !AllowedURL(input.Origin, s.options.AllowedOrigins) {
		return false, errors.New("登录来源未授权")
	}
	if err := s.authorized(ctx); err != nil {
		return false, err
	}
	for _, secret := range []string{input.Username, input.Password, input.OTP} {
		if secret != "" {
			s.mu.Lock()
			s.options.SensitiveValues = append(s.options.SensitiveValues, secret)
			s.mu.Unlock()
		}
	}
	if s.agent != nil {
		s.agent.InvalidateRefs()
	}
	res, err := s.page.Context(ctx).Eval(fillScript, input)
	if err != nil {
		return false, err
	}
	return res.Value.Bool(), nil
}

func (s *rodSession) Cookies(ctx context.Context, urls []string) ([]Cookie, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.cookiesLocked(ctx, urls)
}

func (s *rodSession) cookiesLocked(ctx context.Context, urls []string) ([]Cookie, error) {
	if len(urls) == 0 {
		return nil, errors.New("导出 Cookie 必须指定授权 URL")
	}
	for _, u := range urls {
		if !AllowedURL(u, s.options.AllowedOrigins) {
			return nil, errors.New("Cookie 导出来源未授权")
		}
	}
	cookies, err := s.page.Context(ctx).Cookies(urls)
	if err != nil {
		return nil, err
	}
	out := make([]Cookie, 0, len(cookies))
	for _, c := range cookies {
		cookie := Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly}
		if !c.Session {
			cookie.Expires = time.Unix(int64(c.Expires), 0)
		}
		out = append(out, cookie)
	}
	return out, nil
}

func (s *rodSession) Close() error {
	var err error
	s.once.Do(func() {
		s.opMu.Lock()
		agent := s.agent
		s.agent = nil
		s.discardStorageInjection()
		s.opMu.Unlock()
		if agent != nil {
			_ = agent.Close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if s.browser.BrowserContextID != "" && s.launcher != nil {
			err = (proto.BrowserClose{}).Call(s.browser)
		} else {
			err = s.browser.Context(ctx).Close()
		}
		s.cancel()
		stopped := true
		if s.launcher != nil {
			stopped = waitForBrowserExit(s.launcher.PID(), 5*time.Second)
			if !stopped {
				s.launcher.Kill()
				stopped = waitForBrowserExit(s.launcher.PID(), 2*time.Second)
				if !stopped {
					err = errors.Join(err, errors.New("browser process did not exit after forced shutdown"))
				}
			}
		}
		if s.bridge != nil {
			_ = s.bridge.Close()
		}
		if stopped {
			s.release()
			s.cleanupOwnedProfile()
		}
	})
	return err
}

func (s *rodSession) takeOwnedProfile() string {
	path := s.ownedProfilePath
	s.ownedProfilePath = ""
	return path
}

func (s *rodSession) browserProcessAlive() bool {
	if s == nil || s.launcher == nil || runtime.GOOS != "linux" {
		return false
	}
	return launcherProcessExists(s.launcher.PID())
}

func (s *rodSession) cleanupOwnedProfile() {
	path := s.takeOwnedProfile()
	if path == "" {
		return
	}
	if err := os.RemoveAll(path); err != nil {
		log.Printf("browser shared_pool_profile_cleanup_failed profile=%s reason=%v", filepath.Base(path), err)
	}
}

func waitForBrowserExit(pid int, timeout time.Duration) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		processRunning := runtime.GOOS == "linux" && pid > 0 && launcherProcessExists(pid)
		if !processRunning {
			return true
		}
		select {
		case <-deadline.C:
			return false
		case <-ticker.C:
		}
	}
}

func launcherProcessExists(pid int) bool {
	_, err := os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

func buildLauncher(ctx context.Context, bin, userDataDir string, headful, stealthMode bool, proxyURL string) *launcher.Launcher {
	l := launcher.New().Context(ctx).Bin(bin).UserDataDir(userDataDir).Headless(!headful).Leakless(false)
	if headful && runtime.GOOS == "linux" {
		l.XVFB("-a")
	}
	// 禁止低内存主机上 Chromium 后台下载 100MB+ 组件与无关网络请求，避免磁盘与 Swap 抖动，同时不影响 Stealth 指纹。
	l.Set("disable-component-update")
	l.Set("disable-background-networking")
	l.Set("no-first-run")
	l.Set("disable-default-apps")
	l.Set("disable-sync")
	l.Set("metrics-recording-only")
	if stealthMode {
		l.Delete("enable-automation")
		l.Set("disable-blink-features", "AutomationControlled")
	}
	if proxyURL != "" {
		l.Proxy(proxyURL)
	}
	return l
}

func isSOCKSProxyURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "socks5:") || strings.HasPrefix(lower, "socks5h:")
}
