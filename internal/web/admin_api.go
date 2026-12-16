package web

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type llmProviderInput struct {
	Name         string         `json:"name"`
	ProviderType string         `json:"provider_type"`
	Config       map[string]any `json:"config"`
	APIKey       string         `json:"api_key"`
	Priority     int            `json:"priority"`
	Enabled      *bool          `json:"enabled"`
}

func (in llmProviderInput) record(id int64) storage.LLMProvider {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	return storage.LLMProvider{ID: id, Name: in.Name, ProviderType: in.ProviderType, Config: in.Config, APIKey: in.APIKey, Priority: in.Priority, Enabled: enabled}
}

func (s *Server) listLLMProviders(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListLLMProviders(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list VLM providers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"llm_providers": items})
}

func (s *Server) createLLMProvider(w http.ResponseWriter, r *http.Request) {
	var input llmProviderInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid VLM provider request")
		return
	}
	id, err := s.store.CreateLLMProvider(r.Context(), input.record(0))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to create VLM provider")
		return
	}
	created, err := s.store.GetLLMProvider(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read VLM provider")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) updateLLMProvider(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid VLM provider id")
		return
	}
	var input llmProviderInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid VLM provider request")
		return
	}
	if input.APIKey == "" {
		current, getErr := s.store.GetLLMProvider(r.Context(), id, true)
		if getErr != nil {
			writeAdminStorageError(w, getErr, "VLM provider not found")
			return
		}
		input.APIKey = current.APIKey
	}
	if err := s.store.UpdateLLMProvider(r.Context(), input.record(id)); err != nil {
		writeAdminStorageError(w, err, "failed to update VLM provider")
		return
	}
	updated, err := s.store.GetLLMProvider(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read VLM provider")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteLLMProvider(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid VLM provider id")
		return
	}
	if err := s.store.DeleteLLMProvider(r.Context(), id); err != nil {
		writeAdminStorageError(w, err, "failed to delete VLM provider")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testLLMProvider(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid VLM provider id")
		return
	}
	item, err := s.store.GetLLMProvider(r.Context(), id, true)
	if err != nil {
		writeAdminStorageError(w, err, "VLM provider not found")
		return
	}
	baseURL, _ := item.Config["base_url"].(string)
	model, _ := item.Config["model"].(string)
	client, err := llm.NewClient([]llm.Provider{{Name: item.Name, BaseURL: baseURL, Model: model, APIKey: item.APIKey, Enabled: true}}, llm.Options{})
	if err == nil {
		err = client.TestProvider(r.Context(), item.Name)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "VLM connectivity or visual capability test failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "visual_capability": true})
}

type proxyInput struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	AccountID *int64 `json:"account_id,omitempty"`
	Priority  int    `json:"priority"`
	Enabled   *bool  `json:"enabled"`
}

func (in proxyInput) record(id int64) storage.Proxy {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	var accountID int64
	if in.AccountID != nil {
		accountID = *in.AccountID
	}
	return storage.Proxy{ID: id, Name: in.Name, URL: in.URL, Username: in.Username, Password: in.Password, AccountID: accountID, Priority: in.Priority, Enabled: enabled, Healthy: true}
}

func (s *Server) listProxies(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListProxies(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list proxies")
		return
	}
	accounts, err := s.store.ListAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list account proxy bindings")
		return
	}
	bindings := map[int64][]string{}
	for _, account := range accounts {
		if account.ProxyID > 0 {
			bindings[account.ProxyID] = append(bindings[account.ProxyID], account.Name)
		}
	}
	for i := range items {
		items[i].BoundAccounts = bindings[items[i].ID]
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxies": items})
}

func (s *Server) createProxy(w http.ResponseWriter, r *http.Request) {
	var input proxyInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid proxy request")
		return
	}
	id, err := s.store.CreateProxy(r.Context(), input.record(0))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to create proxy")
		return
	}
	created, err := s.store.GetProxy(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read proxy")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) updateProxy(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid proxy id")
		return
	}
	var input proxyInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid proxy request")
		return
	}
	current, err := s.store.GetProxy(r.Context(), id)
	if err != nil {
		writeAdminStorageError(w, err, "proxy not found")
		return
	}
	if input.Username == "" {
		input.Username = current.Username
	}
	if input.Password == "" {
		input.Password = current.Password
	}
	if input.URL == "" {
		input.URL = current.URL
	}
	if input.AccountID == nil {
		accountID := current.AccountID
		input.AccountID = &accountID
	}
	if input.Enabled == nil {
		value := current.Enabled
		input.Enabled = &value
	}
	if err := s.store.UpdateProxy(r.Context(), input.record(id)); err != nil {
		writeAdminStorageError(w, err, "failed to update proxy")
		return
	}
	updated, err := s.store.GetProxy(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read proxy")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteProxy(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid proxy id")
		return
	}
	if err := s.store.DeleteProxy(r.Context(), id); err != nil {
		writeAdminStorageError(w, err, "failed to delete proxy")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type notifyChannelInput struct {
	Name    string            `json:"name"`
	Type    string            `json:"type"`
	Config  map[string]any    `json:"config"`
	Secrets map[string]string `json:"secrets"`
	Enabled *bool             `json:"enabled"`
}

func (in notifyChannelInput) record(id int64) storage.NotifyChannel {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	return storage.NotifyChannel{ID: id, Name: in.Name, Type: in.Type, Config: in.Config, Secrets: in.Secrets, Enabled: enabled}
}

func (s *Server) listNotifyChannels(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListNotifyChannels(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list notification channels")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"notify_channels": items})
}

func (s *Server) createNotifyChannel(w http.ResponseWriter, r *http.Request) {
	var input notifyChannelInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid notification channel request")
		return
	}
	id, err := s.store.CreateNotifyChannel(r.Context(), input.record(0))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to create notification channel")
		return
	}
	created, err := s.store.GetNotifyChannel(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read notification channel")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) updateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid notification channel id")
		return
	}
	var input notifyChannelInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid notification channel request")
		return
	}
	if input.Enabled == nil {
		current, getErr := s.store.GetNotifyChannel(r.Context(), id)
		if getErr != nil {
			writeAdminStorageError(w, getErr, "notification channel not found")
			return
		}
		input.Enabled = &current.Enabled
	}
	if err := s.store.UpdateNotifyChannel(r.Context(), input.record(id)); err != nil {
		writeAdminStorageError(w, err, "failed to update notification channel")
		return
	}
	updated, err := s.store.GetNotifyChannel(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read notification channel")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid notification channel id")
		return
	}
	if err := s.store.DeleteNotifyChannel(r.Context(), id); err != nil {
		writeAdminStorageError(w, err, "failed to delete notification channel")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testNotifyChannel(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid notification channel id")
		return
	}
	if s.notifications == nil {
		writeError(w, http.StatusServiceUnavailable, "notification engine is unavailable")
		return
	}
	if err := s.notifications.TestChannel(r.Context(), id); err != nil {
		writeError(w, http.StatusBadGateway, "test notification delivery failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type challengeTraceResponse struct {
	ID            int64          `json:"id"`
	AccountID     int64          `json:"account_id,omitempty"`
	ChallengeType string         `json:"challenge_type"`
	Status        string         `json:"status"`
	Metadata      map[string]any `json:"metadata,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	Screenshot    string         `json:"screenshot_data_url,omitempty"`
}

func (s *Server) listChallengeTraces(w http.ResponseWriter, r *http.Request) {
	var accountID int64
	if raw := r.URL.Query().Get("account_id"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "invalid account_id")
			return
		}
		accountID = parsed
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1000 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 1000")
			return
		}
		limit = parsed
	}
	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since must be an RFC3339 timestamp")
			return
		}
		since = parsed
	}
	items, err := s.store.ListChallengeTraces(r.Context(), accountID, since, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list challenge traces")
		return
	}
	response := make([]challengeTraceResponse, 0, len(items))
	for _, item := range items {
		trace := challengeTraceResponse{ID: item.ID, AccountID: item.AccountID, ChallengeType: item.ChallengeType, Status: item.Status, Metadata: item.Metadata, CreatedAt: item.CreatedAt}
		if len(item.Evidence) > 0 {
			trace.Screenshot = "data:image/png;base64," + base64.StdEncoding.EncodeToString(item.Evidence)
		}
		response = append(response, trace)
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge_traces": response})
}

func parseAdminID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

func writeAdminStorageError(w http.ResponseWriter, err error, fallback string) {
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, storage.ErrAccountNotFound) {
		writeError(w, http.StatusNotFound, "resource not found")
		return
	}
	message := fallback
	if strings.Contains(strings.ToLower(err.Error()), "required") || strings.Contains(strings.ToLower(err.Error()), "invalid") || strings.Contains(strings.ToLower(err.Error()), "must") || strings.Contains(strings.ToLower(err.Error()), "unsupported") {
		writeError(w, http.StatusBadRequest, message)
		return
	}
	writeError(w, http.StatusInternalServerError, message)
}
