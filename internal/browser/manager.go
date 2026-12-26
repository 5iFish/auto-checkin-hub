package browser

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod/lib/proto"
)

const defaultNavigateTimeout = 30 * time.Second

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
	// NavigateTimeout 控制页面导航与 WaitLoad 的单次子超时；默认 30s。
	NavigateTimeout        time.Duration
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
	activeNormal    map[string]Session
	resetting       map[string]bool
	persistent      map[string]*persistentSession
	openSession     func(context.Context, OpenOptions) (Session, error)
	autoResidents   map[int64]bool
	maxResidents    int
	residentPending int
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
	manager := &Manager{
		config:        config,
		active:        map[string]bool{},
		activeNormal:  map[string]Session{},
		resetting:     map[string]bool{},
		persistent:    map[string]*persistentSession{},
		autoResidents: map[int64]bool{},
		maxResidents:  maxResidentBrowsers,
	}
	for _, id := range config.AutoResidentAccountIDs {
		manager.autoResidents[id] = true
	}
	manager.openSession = manager.openFresh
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
func (m *Manager) Open(ctx context.Context, options OpenOptions) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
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
	if m.activeNormal[path] != nil || m.resetting[path] {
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
	if entry != nil {
		entry.leased = true
		entry.lastUsed = time.Now()
		m.mu.Unlock()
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
		return m.newPersistentLease(path, entry, options), nil
	}

	isResidentAccount := m.autoResidents[options.AccountID]
	evicted, err = m.reserveBrowserSlotLocked()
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

	// Browser process lifetime is decoupled from the job ctx so in-place
	// PromoteResident can keep the exact running Chromium alive after the job
	// ends, while normal Close() explicitly shuts it down and waits for exit.
	session, openErr := m.openSession(context.Background(), options)
	if openErr != nil {
		m.releaseReservedBrowserSlot()
		return nil, openErr
	}
	if m.config.LoadResidentState != nil {
		state, loadErr := m.config.LoadResidentState(options.AccountID)
		if loadErr != nil {
			_ = session.Close()
			m.releaseReservedBrowserSlot()
			return nil, loadErr
		}
		if len(state) != 0 {
			restorer, ok := session.(interface{ RestoreResidentState([]byte) error })
			if !ok {
				_ = session.Close()
				m.releaseReservedBrowserSlot()
				return nil, errors.New("browser session cannot restore saved runtime state")
			}
			if restoreErr := restorer.RestoreResidentState(state); restoreErr != nil {
				_ = session.Close()
				m.releaseReservedBrowserSlot()
				return nil, restoreErr
			}
		}
	}

	m.mu.Lock()
	if m.persistent[path] != nil || m.activeNormal[path] != nil {
		m.releaseReservedBrowserSlotLocked()
		m.mu.Unlock()
		_ = session.Close()
		return nil, errors.New("浏览器会话并发初始化冲突")
	}
	if isResidentAccount || m.autoResidents[options.AccountID] {
		entry = &persistentSession{
			session:          session,
			options:          options,
			profilePath:      path,
			proxyFingerprint: fingerprint,
			accountID:        options.AccountID,
			leased:           true,
			lastUsed:         time.Now(),
		}
		m.persistent[path] = entry
		m.releaseReservedBrowserSlotLocked()
		m.mu.Unlock()
		return m.newPersistentLease(path, entry, options), nil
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

func (m *Manager) newPersistentLease(path string, entry *persistentSession, options OpenOptions) *persistentLease {
	return &persistentLease{
		Session: entry.session,
		report: func(state State) {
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
		},
		release: func() {
			m.mu.Lock()
			if current := m.persistent[path]; current == entry {
				current.leased = false
				current.lastUsed = time.Now()
			}
			m.mu.Unlock()
		},
	}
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
	live := len(m.persistent) + len(m.activeNormal) + m.residentPending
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
		if entry.leased {
			continue
		}
		candidates = append(candidates, candidate{path: path, entry: entry})
	}
	if len(candidates) < needed {
		return nil, errors.New("当前浏览器会话正在使用，无法启动新的浏览器进程")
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

func (m *Manager) retireEvictedResident(entry *persistentSession, saveState bool) {
	if entry == nil {
		return
	}
	if saveState {
		m.saveSessionRuntimeState(entry.accountID, entry.session)
	}
	if closeErr := entry.session.Close(); closeErr != nil {
		log.Printf("browser resident_close_failed account=%d reason=%v", entry.accountID, closeErr)
	}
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
	s.blocked = s.blocked || isBlocked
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
			entry.lastUsed = time.Now()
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
			current.lastUsed = time.Now()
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
		s.manager.retireEvictedResident(candidate, true)
	}

	s.manager.mu.Lock()
	if current := s.manager.persistent[path]; current != nil {
		if !ownedNormalSlot {
			s.manager.releaseReservedBrowserSlotLocked()
		}
		if current.session == s.Session {
			s.resident = true
			current.lastUsed = time.Now()
			s.manager.mu.Unlock()
			return nil
		}
		s.manager.mu.Unlock()
		return errors.New("a different resident browser already exists for this profile")
	}
	delete(s.manager.activeNormal, path)
	delete(s.manager.active, path)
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
		lastUsed:         time.Now(),
	}
	if !ownedNormalSlot {
		s.manager.releaseReservedBrowserSlotLocked()
	}
	s.manager.autoResidents[s.options.AccountID] = true
	s.resident = true
	s.blocked = true
	s.manager.mu.Unlock()

	if s.manager.config.PersistResident != nil {
		if err := s.manager.config.PersistResident(s.options.AccountID, true); err != nil {
			log.Printf("browser resident_marker_persist_failed account=%d reason=%v", s.options.AccountID, err)
		}
	}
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
				entry.lastUsed = time.Now()
			}
			s.manager.mu.Unlock()
		}
		return nil
	}

	// Normal non-blocked task: persist latest encrypted runtime_state before
	// closing Chromium, and release the global active slot only AFTER exit.
	if !blocked && s.manager != nil {
		s.manager.saveSessionRuntimeState(s.options.AccountID, s.Session)
	}
	closeErr := s.Session.Close()
	if s.manager != nil && path != "" {
		s.manager.mu.Lock()
		if s.manager.activeNormal[path] == s.Session {
			delete(s.manager.activeNormal, path)
		}
		s.manager.mu.Unlock()
	}
	return closeErr
}

func (m *Manager) persistentEnabled(accountID int64) bool {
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
	statuses := make([]PersistentStatus, 0, len(m.autoResidents))
	seen := map[int64]bool{}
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
		})
		seen[entry.accountID] = true
	}
	for id := range m.autoResidents {
		if !seen[id] {
			statuses = append(statuses, PersistentStatus{AccountID: id, Configured: true})
			seen[id] = true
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
	path, err := ProfilePath(m.config.DataDir, fmt.Sprintf("account:%d", accountID))
	if err != nil {
		return err
	}
	m.mu.Lock()
	if !m.autoResidents[accountID] {
		m.mu.Unlock()
		return errors.New("账号未启用持久化浏览器")
	}
	if m.activeNormal[path] != nil || m.resetting[path] {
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
	if m.config.PersistResident != nil {
		if err := m.config.PersistResident(accountID, false); err != nil {
			rollback()
			return err
		}
	}
	if m.config.ClearResidentState != nil {
		if err := m.config.ClearResidentState(accountID); err != nil {
			rollback()
			return err
		}
	}

	m.mu.Lock()
	delete(m.resetting, path)
	delete(m.autoResidents, accountID)
	if entry != nil && m.persistent[path] == entry {
		delete(m.persistent, path)
	}
	m.mu.Unlock()
	if entry != nil {
		if closeErr := entry.session.Close(); closeErr != nil {
			return closeErr
		}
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
	normals := make([]Session, 0, len(m.activeNormal))
	for _, sess := range m.activeNormal {
		normals = append(normals, sess)
	}
	m.activeNormal = map[string]Session{}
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
	return result
}
