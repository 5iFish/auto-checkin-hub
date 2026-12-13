package storage

import "context"

// CredentialSnapshot 在 HTTP、浏览器与 Vault 之间维护同一份 CAS 版本，禁止陈旧结果覆盖并发更新。
type CredentialSnapshot struct {
	Store     *Store
	AccountID int64
	Values    map[string][]byte
	Original  map[string][]byte
	Versions  map[string]uint64
}

func LoadCredentialSnapshot(ctx context.Context, store *Store, id int64) (*CredentialSnapshot, error) {
	s := &CredentialSnapshot{Store: store, AccountID: id, Values: map[string][]byte{}, Original: map[string][]byte{}, Versions: map[string]uint64{}}
	return s, s.Reload(ctx)
}

// Reload 保留 map 身份，已有 provider.Session 同步看到浏览器 CAS 写回的新值。
func (s *CredentialSnapshot) Reload(ctx context.Context) error {
	records, err := s.Store.ListCredentials(ctx, s.AccountID)
	if err != nil {
		return err
	}
	for name := range s.Values {
		if !transientCredential(name) {
			delete(s.Values, name)
		}
	}
	clear(s.Original)
	clear(s.Versions)
	for name, record := range records {
		s.Values[name] = append([]byte(nil), record.Value...)
		s.Original[name] = append([]byte(nil), record.Value...)
		s.Versions[name] = record.Version
	}
	return nil
}

func (s *CredentialSnapshot) Flush(ctx context.Context) error {
	values, expected := map[string][]byte{}, map[string]uint64{}
	for name, value := range s.Values {
		if transientCredential(name) {
			continue
		}
		if old, ok := s.Original[name]; ok && string(old) == string(value) {
			continue
		}
		values[name] = value
		expected[name] = s.Versions[name]
	}
	if len(values) == 0 {
		return nil
	}
	if err := s.Store.PutCredentialsCAS(ctx, s.AccountID, values, expected); err != nil {
		return err
	}
	for name, value := range values {
		s.Original[name] = append([]byte(nil), value...)
		s.Versions[name]++
	}
	return nil
}

func transientCredential(name string) bool {
	return name == "auth_mode" || name == "checkin_mode" || name == "challenge_token"
}
