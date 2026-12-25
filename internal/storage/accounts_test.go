package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestAccountCRUDCheckInHistoryAndUsageCache(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	id, err := store.CreateAccountWithOptions(ctx, AccountInput{Name: "account", SiteType: "newapi", BaseURL: "https://example.test", Enabled: true, AuthMode: "token", CheckInMode: "api", CheckInAt: "08:30", JitterMinutes: 5, Timezone: "Asia/Shanghai"})
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("pat-secret")
	version, err := store.PutCredential(ctx, id, "access_token", secret, 0)
	if err != nil || version != 1 {
		t.Fatalf("write credential version=%d err=%v", version, err)
	}
	credentials, err := store.ListCredentials(ctx, id)
	if err != nil || !bytes.Equal(credentials["access_token"].Value, secret) {
		t.Fatalf("read credentials=%+v err=%v", credentials, err)
	}
	var raw []byte
	if err := store.db.QueryRowContext(ctx, `SELECT ciphertext FROM credentials WHERE account_id=? AND name='access_token'`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, secret) {
		t.Fatal("credential stored in plaintext")
	}
	old := time.Now().AddDate(0, 0, -31)
	recent := time.Now().Add(-time.Hour)
	if err := store.SaveCheckIn(ctx, id, "succeeded", "daily", old); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCheckIn(ctx, id, "succeeded", "today", recent); err != nil {
		t.Fatal(err)
	}
	logs, err := store.RecentCheckInLogs(ctx, id, time.Now())
	if err != nil || len(logs) != 1 || logs[0].Message != "today" {
		t.Fatalf("30-day query: %+v err=%v", logs, err)
	}
	profile := map[string]any{"health": []int{100, 0}, "balance": "1.2"}
	if err := store.SaveUsageCache(ctx, id, profile, time.Now()); err != nil {
		t.Fatal(err)
	}
	var cached map[string]any
	at, ok, err := store.GetUsageCache(ctx, id, &cached)
	if err != nil || !ok || at.IsZero() || cached["balance"] != "1.2" {
		t.Fatalf("usage cache: at=%v ok=%v value=%v err=%v", at, ok, cached, err)
	}
	updated, err := store.GetAccount(ctx, id)
	if err != nil || updated.Status != "succeeded" || updated.LastCheckInAt == nil || updated.Name != "account" {
		t.Fatalf("account check-in state: %+v err=%v", updated, err)
	}
	if err := store.SetAccountStatus(ctx, id, "challenge_required", "browser verification"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, AccountInput{Name: "renamed", SiteType: "newapi", BaseURL: "https://example.test", Enabled: false, AuthMode: "cookie", CheckInMode: "login", CheckInAt: "10:00", Timezone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	updated, err = store.GetAccount(ctx, id)
	if err != nil || updated.Name != "renamed" || updated.Enabled || updated.AuthMode != "cookie" || updated.Status != "challenge_required" {
		t.Fatalf("update account: %+v err=%v", updated, err)
	}
	if err := store.DeleteAccount(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetAccount(ctx, id); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("expected not found after delete, got %v", err)
	}
}

func TestCredentialCASBatchIsAtomic(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	id, err := store.CreateAccount(ctx, "cas", "newapi", "https://example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutCredentialsCAS(ctx, id, map[string][]byte{"access_token": []byte("one"), "refresh_token": []byte("two")}, map[string]uint64{"access_token": 0, "refresh_token": 0}); err != nil {
		t.Fatal(err)
	}
	err = store.PutCredentialsCAS(ctx, id, map[string][]byte{"access_token": []byte("changed"), "refresh_token": []byte("stale")}, map[string]uint64{"access_token": 1, "refresh_token": 0})
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected stale CAS error, got %v", err)
	}
	values, err := store.ListCredentials(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if string(values["access_token"].Value) != "one" || string(values["refresh_token"].Value) != "two" {
		encoded, _ := json.Marshal(values)
		t.Fatalf("failed transaction was not atomic: %s", encoded)
	}
	created, err := store.GetAccount(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if created.CheckInAt != "09:00" || created.JitterMinutes != 10 || created.Timezone != "Asia/Shanghai" {
		t.Fatalf("CreateAccount default schedule mismatch: %+v", created)
	}
}
