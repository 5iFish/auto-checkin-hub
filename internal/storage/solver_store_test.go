package storage

import (
	"bytes"
	"context"
	"database/sql"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSolverStorageRejectsTamperingAndInvalidInputs(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	if _, err := store.CreateLLMProvider(ctx, LLMProvider{}); err == nil {
		t.Fatal("空模型")
	}
	if _, err := store.CreateLLMProvider(ctx, LLMProvider{Name: "bad", ProviderType: "openai", Config: map[string]any{"api_key": "plaintext"}}); err == nil {
		t.Fatal("明文密钥配置")
	}
	if err := store.UpdateLLMProvider(ctx, LLMProvider{}); err == nil {
		t.Fatal("非法更新")
	}
	if err := store.DeleteLLMProvider(ctx, 999); err != sql.ErrNoRows {
		t.Fatalf("%v", err)
	}
	for _, raw := range []string{"file:///x", "http://proxy/?password=secret", "http://proxy/path"} {
		if _, err := store.CreateProxy(ctx, Proxy{Name: "invalid", URL: raw}); err == nil {
			t.Fatal("非法代理", raw)
		}
	}
	if err := store.UpdateProxy(ctx, Proxy{}); err == nil {
		t.Fatal("非法代理更新")
	}
	if err := store.DeleteProxy(ctx, 999); err != sql.ErrNoRows {
		t.Fatalf("%v", err)
	}
	if err := store.ReportProxyResult(ctx, 999, false); err != sql.ErrNoRows {
		t.Fatalf("%v", err)
	}
	if _, err := store.SelectProxy(ctx, 0); err != sql.ErrNoRows {
		t.Fatalf("%v", err)
	}
	a, err := store.CreateLLMProvider(ctx, LLMProvider{Name: "a", ProviderType: "openai", APIKey: "key-a", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := store.CreateLLMProvider(ctx, LLMProvider{Name: "b", ProviderType: "openai", APIKey: "key-b", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `UPDATE llm_providers SET secret_ciphertext=(SELECT secret_ciphertext FROM llm_providers WHERE id=?) WHERE id=?`, a, b); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetLLMProvider(ctx, b, true); err == nil {
		t.Fatal("AAD 未阻止跨行密文替换")
	}
	p, err := store.CreateProxy(ctx, Proxy{Name: "p", URL: "http://proxy:80", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `UPDATE proxies SET auth_ciphertext=X'00' WHERE id=?`, p); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetProxy(ctx, p); err == nil {
		t.Fatal("损坏代理密文被接受")
	}
	if _, err := store.SaveChallengeTrace(ctx, ChallengeTrace{}); err == nil {
		t.Fatal("空审计")
	}
}

func TestTraceSupportsSQLiteDefaultTimeFormat(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO challenge_traces(challenge_type,status) VALUES ('legacy','done')`); err != nil {
		t.Fatal(err)
	}
	traces, err := store.ListChallengeTraces(ctx, 0, time.Now().Add(-time.Hour), 0)
	if err != nil || len(traces) != 1 {
		t.Fatalf("%+v %v", traces, err)
	}
	if traces[0].CreatedAt.IsZero() {
		t.Fatal("SQLite 默认时间未解析")
	}
}

func TestLLMProviderCRUDMasksAndEncryptsAPIKey(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	firstID, err := store.CreateLLMProvider(ctx, LLMProvider{
		Name: "first", ProviderType: "openai-compatible", APIKey: "sk-test-secret-value",
		Enabled: true, Config: map[string]any{"base_url": "https://llm.example/v1", "model": "vision-a"},
	})
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := store.CreateLLMProvider(ctx, LLMProvider{
		Name: "second", ProviderType: "openai-compatible", APIKey: "key-second", Enabled: true,
		Config: map[string]any{"base_url": "https://llm.example/v1", "model": "vision-b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var ciphertext, config string
	if err := store.DB().QueryRowContext(ctx, `SELECT CAST(secret_ciphertext AS TEXT), config_json FROM llm_providers WHERE id = ?`, firstID).Scan(&ciphertext, &config); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ciphertext, "sk-test-secret-value") || strings.Contains(config, "sk-test-secret-value") || strings.Contains(config, "api_key") || strings.Contains(config, "_ach_priority") {
		t.Fatalf("secret or deprecated priority leaked to storage: cipher=%q config=%q", ciphertext, config)
	}
	masked, err := store.GetLLMProvider(ctx, firstID)
	if err != nil {
		t.Fatal(err)
	}
	if masked.APIKey != "" || masked.MaskedAPIKey != "***alue" {
		t.Fatalf("unexpected masked provider: %#v", masked)
	}
	revealed, err := store.GetLLMProvider(ctx, firstID, true)
	if err != nil || revealed.APIKey != "sk-test-secret-value" {
		t.Fatalf("secret decryption failed: %#v, %v", revealed, err)
	}
	all, err := store.ListLLMProviders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != firstID || all[1].ID != secondID {
		t.Fatalf("providers were not ID-sorted: %#v", all)
	}
	enabled, err := store.ListEnabledLLMProviders(ctx)
	if err != nil || len(enabled) != 1 || enabled[0].APIKey != "sk-test-secret-value" {
		t.Fatalf("enabled provider retrieval failed: %#v, %v", enabled, err)
	}
	updated := revealed
	updated.Name = "first-v2"
	updated.APIKey = "rotated-secret"
	if err := store.UpdateLLMProvider(ctx, updated); err != nil {
		t.Fatal(err)
	}
	after, err := store.GetLLMProvider(ctx, firstID, true)
	if err != nil || after.APIKey != "rotated-secret" || after.Version != 2 {
		t.Fatalf("provider update failed: %#v, %v", after, err)
	}
	if err := store.DeleteLLMProvider(ctx, secondID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetLLMProvider(ctx, secondID); err == nil {
		t.Fatal("deleted provider still exists")
	}
}

func TestProxyCRUDEncryptionSelectionAndHealth(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	accountID, err := store.CreateAccount(ctx, "proxy-account", "newapi", "https://site.example")
	if err != nil {
		t.Fatal(err)
	}
	unboundAccountID, err := store.CreateAccount(ctx, "direct-account", "newapi", "https://direct.example")
	if err != nil {
		t.Fatal(err)
	}
	accountProxyID, err := store.CreateProxy(ctx, Proxy{
		Name: "account", URL: "http://proxyuser:proxypass@127.0.0.1:9000", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, accountID, AccountInput{
		Name: "proxy-account", SiteType: "newapi", BaseURL: "https://site.example", Enabled: true,
		AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: accountProxyID,
	}); err != nil {
		t.Fatal(err)
	}
	defaultID, err := store.CreateProxy(ctx, Proxy{
		Name: "default", URL: "socks5://default-user:default-pass@127.0.0.1:9001", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SelectProxy(ctx, unboundAccountID); err != sql.ErrNoRows {
		t.Fatalf("unbound account must connect directly instead of inheriting AccountID==0 proxy: %v", err)
	}
	if _, err := store.SelectProxy(ctx, 0); err != sql.ErrNoRows {
		t.Fatalf("accountID=0 must not select AccountID==0 proxy: %v", err)
	}
	var rawURL string
	var ciphertext []byte
	if err := store.DB().QueryRowContext(ctx, `SELECT proxy_url, auth_ciphertext FROM proxies WHERE id = ?`, accountProxyID).Scan(&rawURL, &ciphertext); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawURL, "proxyuser") || bytes.Contains(ciphertext, []byte("proxypass")) || bytes.Contains(ciphertext, []byte("proxyuser")) {
		t.Fatalf("proxy credentials were not isolated/encrypted: URL=%q ciphertext=%q", rawURL, ciphertext)
	}
	proxy, err := store.SelectProxy(ctx, accountID)
	if err != nil || proxy.ID != accountProxyID || proxy.Username != "proxyuser" || proxy.Password != "proxypass" {
		t.Fatalf("account proxy selection failed: %#v, %v", proxy, err)
	}
	for i := 0; i < proxyFailureThreshold; i++ {
		if err := store.ReportProxyResult(ctx, accountProxyID, false); err != nil {
			t.Fatal(err)
		}
	}
	proxy, err = store.GetProxy(ctx, accountProxyID)
	if err != nil || proxy.Healthy || proxy.FailureCount != proxyFailureThreshold {
		t.Fatalf("proxy failure health was not updated: %#v, %v", proxy, err)
	}
	if fallback, err := store.SelectProxy(ctx, accountID); err == nil || err == sql.ErrNoRows {
		t.Fatalf("unhealthy account proxy must fail instead of falling back to unbound proxy or direct: %#v, %v", fallback, err)
	}
	if _, err := store.SelectProxy(ctx, unboundAccountID); err != sql.ErrNoRows {
		t.Fatalf("unbound account must stay direct when another account's proxy is unhealthy: %v", err)
	}
	if err := store.ReportProxyResult(ctx, accountProxyID, true); err != nil {
		t.Fatal(err)
	}
	proxy, err = store.GetProxy(ctx, accountProxyID)
	if err != nil || !proxy.Healthy || proxy.FailureCount != 0 {
		t.Fatalf("proxy success did not restore health: %#v, %v", proxy, err)
	}
	proxy.Name = "account-updated"
	if err := store.UpdateProxy(ctx, proxy); err != nil {
		t.Fatal(err)
	}
	if updated, err := store.GetProxy(ctx, accountProxyID); err != nil || updated.Name != "account-updated" {
		t.Fatalf("proxy update failed: %#v, %v", updated, err)
	}
	if err := store.DeleteProxy(ctx, defaultID); err != nil {
		t.Fatal(err)
	}
}

func TestChallengeTraceEncryptedEvidenceQueryAndRetention(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	accountID, err := store.CreateAccount(ctx, "trace-account", "newapi", "https://site.example")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 10, 12, 0, 0, 0, time.UTC)
	traceID, err := store.SaveChallengeTrace(ctx, ChallengeTrace{
		AccountID: accountID, ChallengeType: "visual", Status: "step", CreatedAt: now,
		Metadata: map[string]any{"action": "click_mark", "model": "vision-test", "duration_ms": 42}, Evidence: []byte("mock screenshot evidence"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var encrypted []byte
	if err := store.DB().QueryRowContext(ctx, `SELECT evidence_ciphertext FROM challenge_traces WHERE id = ?`, traceID).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, []byte("mock screenshot evidence")) {
		t.Fatal("challenge evidence is stored in plaintext")
	}
	traces, err := store.ListChallengeTraces(ctx, accountID, now.Add(-time.Hour), 10)
	if err != nil || len(traces) != 1 || traces[0].ID != traceID || len(traces[0].Evidence) != 0 || !traces[0].HasEvidence || traces[0].Metadata["action"] != "click_mark" {
		t.Fatalf("trace readback failed: %#v, %v", traces, err)
	}
	evidence, err := store.GetChallengeTraceEvidence(ctx, traceID)
	if err != nil || string(evidence) != "mock screenshot evidence" {
		t.Fatalf("lazy evidence read failed: %q, %v", evidence, err)
	}
	if _, err := store.SaveChallengeTrace(ctx, ChallengeTrace{AccountID: accountID, ChallengeType: "old", Status: "done", CreatedAt: now.Add(-8 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveChallengeTrace(ctx, ChallengeTrace{AccountID: accountID, ChallengeType: "new", Status: "done", CreatedAt: now.Add(-6 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.CleanupChallengeTraces(ctx, now)
	if err != nil || deleted != 1 {
		t.Fatalf("cleanup deleted %d rows, err=%v; want one", deleted, err)
	}
	remaining, err := store.ListChallengeTraces(ctx, accountID, time.Time{}, 10)
	if err != nil || len(remaining) != 2 {
		t.Fatalf("unexpected traces after cleanup: %#v, %v", remaining, err)
	}
	var count int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM challenge_traces WHERE challenge_type = 'old'`).Scan(&count); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expired trace remains: count=%d", count)
	}
}

func TestChallengeTraceCleanupEnforcesRowCap(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	now := time.Date(2026, time.January, 10, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if _, err := store.SaveChallengeTrace(ctx, ChallengeTrace{ChallengeType: "waf", Status: "step", CreatedAt: now.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	deleted, err := store.CleanupChallengeTracesWithLimits(ctx, now.Add(time.Hour), 7, 2)
	if err != nil || deleted != 3 {
		t.Fatalf("cleanup deleted=%d err=%v; want 3 rows", deleted, err)
	}
	traces, err := store.ListChallengeTraces(ctx, 0, time.Time{}, 10)
	if err != nil || len(traces) != 2 || traces[0].CreatedAt != now.Add(4*time.Minute) {
		t.Fatalf("unexpected capped traces: %#v, err=%v", traces, err)
	}
}

func TestAccountProxyBindingIsAuthoritative(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	accountID, err := store.CreateAccount(ctx, "bound-account", "newapi", "https://site.example")
	if err != nil {
		t.Fatal(err)
	}
	proxyID, err := store.CreateProxy(ctx, Proxy{Name: "bound", URL: "http://127.0.0.1:9000", Username: "user", Password: "pass", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, accountID, AccountInput{
		Name: "bound-account", SiteType: "newapi", BaseURL: "https://site.example", Enabled: true,
		AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	account, err := store.GetAccount(ctx, accountID)
	if err != nil || account.ProxyID != proxyID || account.ProxyName != "bound" {
		t.Fatalf("account proxy binding was not persisted: %+v %v", account, err)
	}
	proxy, bound, err := store.AccountProxy(ctx, accountID)
	if err != nil || !bound || proxy.ID != proxyID || proxy.Username != "user" || proxy.Password != "pass" {
		t.Fatalf("bound proxy lookup failed: %+v bound=%v err=%v", proxy, bound, err)
	}
	disabled := proxy
	disabled.Enabled = false
	if err := store.UpdateProxy(ctx, disabled); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AccountProxy(ctx, accountID); err == nil {
		t.Fatal("disabled bound proxy must fail instead of falling back")
	}
	if _, err := store.SelectProxy(ctx, accountID); err == nil {
		t.Fatal("SelectProxy must not silently bypass a disabled bound proxy")
	}
	if err := store.DeleteProxy(ctx, proxyID); err != nil {
		t.Fatal(err)
	}
	account, err = store.GetAccount(ctx, accountID)
	if err != nil || account.ProxyID != 0 || account.ProxyName != "" {
		t.Fatalf("deleting the proxy must clear the account binding: %+v %v", account, err)
	}
}

func TestStoreSupportsSOCKS5hProxyURL(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	id, err := store.CreateProxy(ctx, Proxy{
		Name: "socks5h-proxy", URL: "SOCKS5H://s5user:s5pass@127.0.0.1:1080/", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateProxy rejected socks5h URL: %v", err)
	}
	got, err := store.GetProxy(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != "socks5h://127.0.0.1:1080" || got.Username != "s5user" || got.Password != "s5pass" {
		t.Fatalf("unexpected normalized socks5h proxy: %+v", got)
	}
}

func TestProxyScopeStrictPerAccountBinding(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	unboundID, err := store.CreateAccount(ctx, "unbound", "sub2api", "https://unbound.example")
	if err != nil {
		t.Fatal(err)
	}
	boundHealthyID, err := store.CreateAccount(ctx, "bound-healthy", "newapi", "https://healthy.example")
	if err != nil {
		t.Fatal(err)
	}
	boundUnhealthyID, err := store.CreateAccount(ctx, "bound-unhealthy", "newapi", "https://unhealthy.example")
	if err != nil {
		t.Fatal(err)
	}
	boundDisabledID, err := store.CreateAccount(ctx, "bound-disabled", "newapi", "https://disabled.example")
	if err != nil {
		t.Fatal(err)
	}

	unhealthyUnboundProxyID, err := store.CreateProxy(ctx, Proxy{
		Name: "unhealthy-unbound", URL: "http://127.0.0.1:7892", Enabled: true, FailureCount: proxyFailureThreshold, Healthy: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	healthyUnboundProxyID, err := store.CreateProxy(ctx, Proxy{
		Name: "healthy-unbound", URL: "http://127.0.0.1:7893", Enabled: true, Healthy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	disabledProxyID, err := store.CreateProxy(ctx, Proxy{
		Name: "disabled-proxy", URL: "http://127.0.0.1:7894", Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	bind := func(accountID int64, name string, proxyID int64) {
		t.Helper()
		if err := store.UpdateAccount(ctx, accountID, AccountInput{
			Name: name, SiteType: "newapi", BaseURL: "https://" + name + ".example", Enabled: true,
			AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: proxyID,
		}); err != nil {
			t.Fatal(err)
		}
	}
	bind(boundHealthyID, "bound-healthy", healthyUnboundProxyID)
	bind(boundUnhealthyID, "bound-unhealthy", unhealthyUnboundProxyID)
	bind(boundDisabledID, "bound-disabled", disabledProxyID)

	// Unbound account ignores both healthy and unhealthy AccountID==0 proxies.
	if _, bound, err := store.AccountProxy(ctx, unboundID); err != nil || bound {
		t.Fatalf("unbound account must not have AccountProxy: bound=%v err=%v", bound, err)
	}
	if _, err := store.SelectProxy(ctx, unboundID); err != sql.ErrNoRows {
		t.Fatalf("unbound account must return sql.ErrNoRows even when enabled+unhealthy unbound proxy exists: %v", err)
	}

	// Explicitly bound healthy proxy is selected.
	got, err := store.SelectProxy(ctx, boundHealthyID)
	if err != nil || got.ID != healthyUnboundProxyID {
		t.Fatalf("bound healthy proxy not selected: %+v err=%v", got, err)
	}

	// Explicitly bound unhealthy proxy must error and never fall back to direct.
	if _, err := store.SelectProxy(ctx, boundUnhealthyID); err == nil || err == sql.ErrNoRows {
		t.Fatalf("bound unhealthy proxy must error: %v", err)
	}

	// Explicitly bound disabled proxy must error on both AccountProxy and SelectProxy.
	if _, _, err := store.AccountProxy(ctx, boundDisabledID); err == nil {
		t.Fatal("disabled bound proxy must error in AccountProxy")
	}
	if _, err := store.SelectProxy(ctx, boundDisabledID); err == nil || err == sql.ErrNoRows {
		t.Fatalf("disabled bound proxy must error in SelectProxy: %v", err)
	}
}

func TestMigrateLegacyProxyBindingsIdempotent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	vault, err := NewVault(bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}

	unboundAccID, err := store.CreateAccount(ctx, "unbound-legacy", "newapi", "https://unbound.example")
	if err != nil {
		t.Fatal(err)
	}
	alreadyBoundAccID, err := store.CreateAccount(ctx, "already-bound", "newapi", "https://bound.example")
	if err != nil {
		t.Fatal(err)
	}
	existingProxyID, err := store.CreateProxy(ctx, Proxy{Name: "existing", URL: "http://127.0.0.1:7800", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, alreadyBoundAccID, AccountInput{
		Name: "already-bound", SiteType: "newapi", BaseURL: "https://bound.example", Enabled: true,
		AuthMode: "token", CheckInMode: "api", CheckInAt: "09:00", Timezone: "Asia/Shanghai", ProxyID: existingProxyID,
	}); err != nil {
		t.Fatal(err)
	}

	legacy1ID, err := store.CreateProxy(ctx, Proxy{Name: "legacy-1", URL: "http://127.0.0.1:7801", Username: "u1", Password: "p1", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	legacy2ID, err := store.CreateProxy(ctx, Proxy{Name: "legacy-2", URL: "http://127.0.0.1:7802", Username: "u2", Password: "p2", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	// Overwrite auth_ciphertext with legacy JSON containing account_id and priority.
	seedLegacy := func(proxyID, accountID int64, user, pass string) {
		t.Helper()
		raw := []byte(`{"username":"` + user + `","password":"` + pass + `","account_id":` + strconv.FormatInt(accountID, 10) + `,"priority":9,"enabled":true,"healthy":true,"failure_count":0}`)
		ct, encErr := vault.Encrypt(raw, proxyAAD(proxyID))
		if encErr != nil {
			t.Fatal(encErr)
		}
		if _, execErr := store.DB().ExecContext(ctx, `UPDATE proxies SET auth_ciphertext = ? WHERE id = ?`, ct, proxyID); execErr != nil {
			t.Fatal(execErr)
		}
	}
	seedLegacy(legacy1ID, unboundAccID, "u1", "p1")
	seedLegacy(legacy2ID, alreadyBoundAccID, "u2", "p2")

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open triggers automatic idempotent legacy proxy binding migration.
	store, err = Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	acc1, err := store.GetAccount(ctx, unboundAccID)
	if err != nil || acc1.ProxyID != legacy1ID {
		t.Fatalf("expected unbound account migrated to legacy proxy %d, got %+v err=%v", legacy1ID, acc1, err)
	}
	acc2, err := store.GetAccount(ctx, alreadyBoundAccID)
	if err != nil || acc2.ProxyID != existingProxyID {
		t.Fatalf("expected already-bound account to keep existing proxy %d, got %+v err=%v", existingProxyID, acc2, err)
	}

	// Verify credentials were preserved and legacy account_id field was stripped.
	p1, err := store.GetProxy(ctx, legacy1ID)
	if err != nil || p1.Username != "u1" || p1.Password != "p1" || !p1.Enabled || !p1.Healthy {
		t.Fatalf("migrated proxy credentials corrupted: %+v err=%v", p1, err)
	}
	verBefore := p1.Version
	if err := store.MigrateLegacyProxyBindings(ctx); err != nil {
		t.Fatal(err)
	}
	p1After, err := store.GetProxy(ctx, legacy1ID)
	if err != nil || p1After.Version != verBefore {
		t.Fatalf("re-running migration should be a no-op (version %d -> %d, err=%v)", verBefore, p1After.Version, err)
	}
}
