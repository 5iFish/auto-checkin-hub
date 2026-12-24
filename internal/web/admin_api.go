package web

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

type llmModelsInput struct {
	BaseURL    string `json:"base_url"`
	APIKey     string `json:"api_key"`
	ProviderID int64  `json:"provider_id"`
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

func (s *Server) llmModels(w http.ResponseWriter, r *http.Request) {
	var input llmModelsInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid model-list request")
		return
	}
	if input.ProviderID > 0 && input.APIKey == "" {
		provider, err := s.store.GetLLMProvider(r.Context(), input.ProviderID, true)
		if err != nil {
			writeAdminStorageError(w, err, "VLM provider not found")
			return
		}
		storedURL, _ := provider.Config["base_url"].(string)
		if storedURL != input.BaseURL {
			writeError(w, http.StatusBadRequest, "base URL does not match saved provider")
			return
		}
		input.APIKey = provider.APIKey
	}
	if strings.TrimSpace(input.APIKey) == "" {
		writeError(w, http.StatusBadRequest, "API key is required")
		return
	}
	models, err := fetchLLMModels(r, input.BaseURL, input.APIKey)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to fetch models from the configured service")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models})
}

func fetchLLMModels(r *http.Request, baseURL, apiKey string) ([]string, error) {
	endpoint, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("invalid model service configuration")
	}
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/models"
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("model endpoint returned status %d", resp.StatusCode)
	}
	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	models := make([]string, 0, len(payload.Data))
	for _, model := range payload.Data {
		if name := strings.TrimSpace(model.ID); name != "" {
			models = append(models, name)
		}
	}
	if len(models) == 0 {
		return nil, fmt.Errorf("model endpoint returned no models")
	}
	return models, nil
}

func (s *Server) createLLMProvider(w http.ResponseWriter, r *http.Request) {
	var input llmProviderInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid VLM provider request")
		return
	}
	if err := s.validateLLMModel(r, input, ""); err != nil {
		writeError(w, http.StatusBadRequest, "select a model returned by the configured service")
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
	if err := s.deactivateOtherLLMProviders(r, id); err != nil {
		writeError(w, http.StatusInternalServerError, "provider saved but could not enforce a single active provider")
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
	if err := s.validateLLMModel(r, input, input.APIKey); err != nil {
		writeError(w, http.StatusBadRequest, "select a model returned by the configured service")
		return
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
	if updated.Enabled {
		if err := s.deactivateOtherLLMProviders(r, id); err != nil {
			writeError(w, http.StatusInternalServerError, "provider saved but could not enforce a single active provider")
			return
		}
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deactivateOtherLLMProviders(r *http.Request, activeID int64) error {
	providers, err := s.store.ListLLMProviders(r.Context(), true)
	if err != nil {
		return err
	}
	for _, provider := range providers {
		if provider.ID == activeID || !provider.Enabled {
			continue
		}
		provider.Enabled = false
		if err := s.store.UpdateLLMProvider(r.Context(), provider); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) validateLLMModel(r *http.Request, input llmProviderInput, apiKey string) error {
	if apiKey == "" {
		apiKey = input.APIKey
	}
	baseURL, _ := input.Config["base_url"].(string)
	model, _ := input.Config["model"].(string)
	models, err := fetchLLMModels(r, baseURL, apiKey)
	if err != nil {
		return err
	}
	for _, available := range models {
		if model == available {
			return nil
		}
	}
	return fmt.Errorf("model is not available")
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
	client, err := llm.NewClient([]llm.Provider{{Name: item.Name, BaseURL: baseURL, Model: model, APIKey: item.APIKey, Enabled: true}}, llm.Options{Timeout: s.config.Solver.VLMTimeout, MaxTokens: s.config.Solver.VLMMaxTokens})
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
	HasScreenshot bool           `json:"has_screenshot"`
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
		trace := challengeTraceResponse{ID: item.ID, AccountID: item.AccountID, ChallengeType: item.ChallengeType, Status: item.Status, Metadata: item.Metadata, CreatedAt: item.CreatedAt, HasScreenshot: item.HasEvidence}
		if len(item.Evidence) > 0 {
			trace.Screenshot = "data:image/png;base64," + base64.StdEncoding.EncodeToString(item.Evidence)
		}
		response = append(response, trace)
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge_traces": response})
}

func (s *Server) challengeTraceScreenshot(w http.ResponseWriter, r *http.Request) {
	id, err := parseAdminID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid trace id")
		return
	}
	evidence, err := s.store.GetChallengeTraceEvidence(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "trace not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read trace screenshot")
		return
	}
	if len(evidence) == 0 {
		writeError(w, http.StatusNotFound, "screenshot unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"screenshot_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(evidence)})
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
