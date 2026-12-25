package storage

import (
	"bytes"
	"context"
	"encoding/json"
)

// CredentialSnapshot 在 HTTP、浏览器与 Vault 之间维护同一份 auth_secrets 与
// account_runtime_states 的 CAS 版本，禁止陈旧结果覆盖并发更新。
type CredentialSnapshot struct {
	Store               *Store
	AccountID           int64
	Values              map[string][]byte
	Original            map[string][]byte
	Versions            map[string]uint64
	Runtime             AccountRuntimeState
	OriginalRuntimeJSON []byte
	RuntimeVersion      uint64
}

func LoadCredentialSnapshot(ctx context.Context, store *Store, id int64) (*CredentialSnapshot, error) {
	s := &CredentialSnapshot{
		Store:     store,
		AccountID: id,
		Values:    map[string][]byte{},
		Original:  map[string][]byte{},
		Versions:  map[string]uint64{},
	}
	return s, s.Reload(ctx)
}

// Reload 保留 Values map 与 &Runtime 指针身份，已有 provider.Session 同步看到浏览器 CAS 写回的新值。
func (s *CredentialSnapshot) Reload(ctx context.Context) error {
	records, err := s.Store.ListCredentials(ctx, s.AccountID)
	if err != nil {
		return err
	}
	clear(s.Values)
	clear(s.Original)
	clear(s.Versions)
	for name, record := range records {
		if !IsSecretKey(name) {
			continue
		}
		s.Values[name] = append([]byte(nil), record.Value...)
		s.Original[name] = append([]byte(nil), record.Value...)
		s.Versions[name] = record.Version
	}
	rt, rtVersion, err := s.Store.GetAccountRuntimeState(ctx, s.AccountID)
	if err != nil {
		return err
	}
	s.Runtime = rt
	s.RuntimeVersion = rtVersion
	encoded, err := json.Marshal(rt)
	if err != nil {
		return err
	}
	s.OriginalRuntimeJSON = encoded
	return nil
}

func (s *CredentialSnapshot) Flush(ctx context.Context) error {
	values, expected := map[string][]byte{}, map[string]uint64{}
	for name, value := range s.Values {
		if old, ok := s.Original[name]; ok && bytes.Equal(old, value) {
			continue
		}
		if len(value) == 0 && s.Versions[name] == 0 {
			continue
		}
		values[name] = value
		expected[name] = s.Versions[name]
	}
	for name := range s.Original {
		if _, exists := s.Values[name]; !exists {
			values[name] = nil
			expected[name] = s.Versions[name]
		}
	}
	if len(values) > 0 {
		if err := s.Store.PutCredentialsCAS(ctx, s.AccountID, values, expected); err != nil {
			return err
		}
		for name, value := range values {
			if len(value) == 0 {
				delete(s.Values, name)
				delete(s.Original, name)
				delete(s.Versions, name)
			} else {
				s.Original[name] = append([]byte(nil), value...)
				s.Versions[name]++
			}
		}
	}

	encodedRuntime, err := json.Marshal(s.Runtime)
	if err != nil {
		return err
	}
	if !bytes.Equal(encodedRuntime, s.OriginalRuntimeJSON) {
		nextVersion, err := s.Store.PutAccountRuntimeStateCAS(ctx, s.AccountID, s.Runtime, s.RuntimeVersion)
		if err != nil {
			return err
		}
		s.RuntimeVersion = nextVersion
		s.OriginalRuntimeJSON = encodedRuntime
	}
	return nil
}
