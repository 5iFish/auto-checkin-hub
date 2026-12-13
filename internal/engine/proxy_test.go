package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/proxytest"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

func TestRunnerUsesAccountBoundProxy(t *testing.T) {
	ctx := context.Background()
	store := testEngineStore(t)
	id := addTestAccount(t, store)
	proxy := proxytest.NewHTTPProxy(t, "user", "pass")
	proxyID, err := store.CreateProxy(ctx, storage.Proxy{Name: "bound", URL: proxy.URL, Username: "user", Password: "pass", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateAccount(ctx, id, storage.AccountInput{
		Name: "sample", SiteType: "newapi", BaseURL: "http://127.0.0.1:8000", Enabled: true,
		AuthMode: "token", CheckInMode: "api", CheckInAt: "09:15", JitterMinutes: 3, Timezone: "Asia/Shanghai", ProxyID: proxyID,
	}); err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Proxy-Used") != "1" {
			t.Error("engine request bypassed the account-bound proxy")
		}
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	p := fakeProvider{run: func(ctx context.Context, _ provider.Session) (provider.CheckInResult, error) {
		client := provider.ApplyProxyTransport(ctx, &http.Client{Timeout: 5 * time.Second})
		response, err := client.Get(target.URL)
		if err != nil {
			return provider.CheckInResult{}, err
		}
		_ = response.Body.Close()
		return provider.CheckInResult{Succeeded: true, Message: "proxied", CheckedAt: time.Now()}, nil
	}}
	runner := newTestRunner(store, p, nil)
	job, err := runner.Enqueue(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, runner, job.ID)
	if finished.Status != JobSucceeded || proxy.Requests() == 0 {
		t.Fatalf("bound proxy was not used: job=%+v requests=%d", finished, proxy.Requests())
	}
}
