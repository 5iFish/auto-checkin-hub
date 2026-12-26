package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	maxStorageInjectionEntries = 16
	maxStorageInjectionKeyLen  = 128
	maxStorageInjectionValue   = 16 << 10
)

type storageInjectionState struct {
	origin string
	remove func() error
	armed  bool
}

type storageInjectionPlan struct {
	origin  string
	local   []StorageValue
	session []StorageValue
}

func (p storageInjectionPlan) empty() bool {
	return len(p.local) == 0 && len(p.session) == 0
}

func normalizeStorageInjection(options OpenOptions) (storageInjectionPlan, error) {
	if len(options.LocalStorage) == 0 && len(options.SessionStorage) == 0 {
		return storageInjectionPlan{}, nil
	}
	origin, err := Origin(options.LocalStorageOrigin)
	if err != nil || !AllowedURL(origin, options.AllowedOrigins) {
		return storageInjectionPlan{}, errors.New("浏览器存储注入来源不在授权白名单内")
	}
	if len(options.LocalStorage)+len(options.SessionStorage) > maxStorageInjectionEntries {
		return storageInjectionPlan{}, errors.New("浏览器存储注入条目过多")
	}
	local, err := normalizeStorageValues(options.LocalStorage)
	if err != nil {
		return storageInjectionPlan{}, err
	}
	session, err := normalizeStorageValues(options.SessionStorage)
	if err != nil {
		return storageInjectionPlan{}, err
	}
	return storageInjectionPlan{origin: origin, local: local, session: session}, nil
}

func normalizeStorageValues(items []StorageValue) ([]StorageValue, error) {
	values := make([]StorageValue, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		key := strings.TrimSpace(item.Key)
		if key == "" || !validStorageText(key, maxStorageInjectionKeyLen) {
			return nil, errors.New("浏览器存储注入键无效")
		}
		if item.Value == "" || !validStorageText(item.Value, maxStorageInjectionValue) {
			return nil, errors.New("浏览器存储注入值无效")
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		values = append(values, StorageValue{Key: key, Value: item.Value})
	}
	return values, nil
}

func validStorageText(value string, maxLen int) bool {
	return utf8.ValidString(value) && len(value) <= maxLen && !hasControlRune(value)
}

func hasControlRune(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func (s *rodSession) installStorageInjection(plan storageInjectionPlan) error {
	s.storageMu.Lock()
	defer s.storageMu.Unlock()
	return s.replaceStorageInjectionLocked(plan)
}

func (s *rodSession) configureStorageInjectionForOptions(plan storageInjectionPlan, options OpenOptions) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storageMu.Lock()
	defer s.storageMu.Unlock()
	if err := s.replaceStorageInjectionLocked(plan); err != nil {
		return err
	}
	s.goal = options.Goal
	s.options.LocalStorageOrigin = options.LocalStorageOrigin
	s.options.LocalStorage = append([]StorageValue(nil), options.LocalStorage...)
	s.options.SessionStorage = append([]StorageValue(nil), options.SessionStorage...)
	s.options.Goal = options.Goal
	s.options.SensitiveValues = append([]string(nil), options.SensitiveValues...)
	return nil
}

func (s *rodSession) replaceStorageInjectionLocked(plan storageInjectionPlan) error {
	var next *storageInjectionState
	if !plan.empty() {
		if s.page == nil {
			return errors.New("浏览器存储注入缺少目标页面或内容")
		}
		encoded, err := json.Marshal(map[string]any{
			"origin":  plan.origin,
			"local":   plan.local,
			"session": plan.session,
		})
		if err != nil {
			return err
		}
		script := fmt.Sprintf(`(() => {
  const config = %s;
  if (window.top !== window) return;
  const expectedOrigin = new URL(config.origin).origin;
  if (location.origin !== expectedOrigin) return;
  try { for (const item of config.local || []) localStorage.setItem(item.key, item.value); } catch (_) {}
  try { for (const item of config.session || []) sessionStorage.setItem(item.key, item.value); } catch (_) {}
})();`, encoded)
		remove, err := s.page.EvalOnNewDocument(script)
		if err != nil {
			return err
		}
		next = &storageInjectionState{origin: plan.origin, remove: remove, armed: true}
	}
	previous := s.storageInjection
	s.injectionPlan = plan
	s.storageInjection = next
	if previous != nil && previous.remove != nil {
		_ = previous.remove()
	}
	return nil
}

func (s *rodSession) finishStorageInjection(ctx context.Context) error {
	info, err := s.page.Context(ctx).Info()
	if err != nil {
		return err
	}
	s.finishStorageInjectionForURL(info.URL)
	return nil
}

func (s *rodSession) finishStorageInjectionForURL(raw string) {
	s.storageMu.Lock()
	defer s.storageMu.Unlock()
	state := s.storageInjection
	if state == nil || !state.armed {
		return
	}
	current, curErr := Origin(raw)
	target, targetErr := Origin(state.origin)
	if curErr != nil || targetErr != nil || current != target {
		return
	}
	s.removeStorageInjectionLocked()
}

func (s *rodSession) removeStorageInjectionLocked() {
	state := s.storageInjection
	s.storageInjection = nil
	if state == nil || state.remove == nil {
		return
	}
	_ = state.remove()
}

func (s *rodSession) storageRedactionSecretsLocked() []string {
	s.storageMu.Lock()
	defer s.storageMu.Unlock()
	secrets := make([]string, 0, len(s.injectionPlan.local)+len(s.injectionPlan.session))
	for _, item := range s.injectionPlan.local {
		if ShouldRedactCookieValue(item.Value) {
			secrets = append(secrets, item.Value)
		}
	}
	for _, item := range s.injectionPlan.session {
		if ShouldRedactCookieValue(item.Value) {
			secrets = append(secrets, item.Value)
		}
	}
	return secrets
}

func (s *rodSession) discardStorageInjection() {
	s.storageMu.Lock()
	defer s.storageMu.Unlock()
	s.removeStorageInjectionLocked()
	s.injectionPlan = storageInjectionPlan{}
}
