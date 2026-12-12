package web

import (
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

//go:embed static/*
var assets embed.FS

const settingsKey = "schedule"

// Version may be overridden at build time with -ldflags.
var Version = "dev"

type scheduleSettings struct {
	CheckInAt     string `json:"checkin_at"`
	JitterMinutes int    `json:"jitter_minutes"`
	Timezone      string `json:"timezone"`
}

type Server struct {
	config    config.Config
	store     *storage.Store
	auth      *auth.Authenticator
	providers map[provider.SiteType]provider.SiteProvider
	version   string
}

func New(cfg config.Config, store *storage.Store, authenticator *auth.Authenticator, providers []provider.SiteProvider) http.Handler {
	registered := make(map[provider.SiteType]provider.SiteProvider, len(providers))
	for _, siteProvider := range providers {
		if siteProvider != nil {
			registered[siteProvider.Type()] = siteProvider
		}
	}
	server := &Server{config: cfg, store: store, auth: authenticator, providers: registered, version: Version}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", server.health)
	mux.HandleFunc("POST /api/v1/auth/login", server.login)
	mux.Handle("GET /api/v1/settings", server.requireAuth(http.HandlerFunc(server.getSettings)))
	mux.Handle("PUT /api/v1/settings", server.requireAuth(http.HandlerFunc(server.putSettings)))
	mux.Handle("GET /api/v1/system/info", server.requireAuth(http.HandlerFunc(server.systemInfo)))
	mux.HandleFunc("/api/v1/", server.apiFallback)
	mux.Handle("/", http.FileServer(http.FS(staticAssets())))
	return securityHeaders(mux)
}

func (s *Server) apiFallback(w http.ResponseWriter, r *http.Request) {
	allowed := ""
	switch r.URL.Path {
	case "/api/v1/health", "/api/v1/settings", "/api/v1/system/info":
		allowed = http.MethodGet
	case "/api/v1/auth/login":
		allowed = http.MethodPost
	case "/api/v1/settings/":
		writeError(w, http.StatusNotFound, "not found")
		return
	default:
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.URL.Path == "/api/v1/settings" {
		allowed = "GET, PUT"
	}
	w.Header().Set("Allow", allowed)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func staticAssets() fs.FS {
	static, err := fs.Sub(assets, "static")
	if err != nil {
		panic(err)
	}
	return static
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	if s.auth == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusServiceUnavailable, "authentication is not configured")
		})
	}
	return s.auth.Middleware(next)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

type loginRequest struct {
	AdminToken string `json:"admin_token,omitempty"`
	Password   string `json:"password,omitempty"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.auth == nil {
		writeError(w, http.StatusServiceUnavailable, "authentication is not configured")
		return
	}
	var request loginRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login request")
		return
	}
	token, err := s.auth.Login(request.AdminToken, request.Password)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "token_type": "Bearer"})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	settings := scheduleSettings{
		CheckInAt:     s.config.Schedule.CheckInAt,
		JitterMinutes: s.config.Schedule.JitterMinutes,
		Timezone:      s.config.Schedule.Timezone,
	}
	if s.store != nil {
		if _, err := s.store.GetSetting(r.Context(), settingsKey, &settings); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read settings")
			return
		}
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var settings scheduleSettings
	if err := decodeJSON(w, r, &settings); err != nil {
		writeError(w, http.StatusBadRequest, "invalid settings request")
		return
	}
	if err := settings.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.store == nil {
		writeError(w, http.StatusServiceUnavailable, "storage is not configured")
		return
	}
	if err := s.store.SetSetting(r.Context(), settingsKey, settings); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save settings")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) systemInfo(w http.ResponseWriter, _ *http.Request) {
	types := make([]string, 0, len(s.providers))
	capabilities := make(map[string]provider.SiteCapabilities, len(s.providers))
	for siteType, siteProvider := range s.providers {
		types = append(types, string(siteType))
		capabilities[string(siteType)] = siteProvider.Capabilities()
	}
	sort.Strings(types)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":      s.version,
		"providers":    types,
		"capabilities": capabilities,
	})
}

func (settings scheduleSettings) validate() error {
	if _, err := time.Parse("15:04", settings.CheckInAt); err != nil {
		return errors.New("checkin_at must use HH:MM")
	}
	if settings.JitterMinutes < 0 || settings.JitterMinutes > 1440 {
		return errors.New("jitter_minutes must be between 0 and 1440")
	}
	if _, err := time.LoadLocation(settings.Timezone); err != nil {
		return errors.New("timezone is invalid")
	}
	return nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}
