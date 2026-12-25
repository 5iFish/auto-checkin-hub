package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type sub2BrowserSolver struct {
	balance *atomic.Int64
	t       *testing.T
}

func (s sub2BrowserSolver) Solve(_ context.Context, request provider.ChallengeRequest) (provider.ChallengeSolution, error) {
	if request.Site != provider.SiteSub2API || request.Metadata["action"] != "browser_action" || request.Metadata["account_id"] == "" {
		s.t.Errorf("invalid challenge: %+v", request)
	}
	s.balance.Add(2)
	return provider.ChallengeSolution{ActionExecuted: true, ActionOutcome: provider.CheckInOutcomeUnknown}, nil
}

func TestSub2APIBrowserActionRunnerVerifiesAndPersists(t *testing.T) {
	var balance atomic.Int64
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/me" {
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"id": 1, "balance": balance.Load()}})
			return
		}
		http.NotFound(w, r)
	}))
	defer site.Close()
	store := testEngineStore(t)
	id, err := store.CreateAccountWithOptions(context.Background(), storage.AccountInput{Name: "browser", SiteType: "sub2api", BaseURL: site.URL, Enabled: true, AuthMode: "token", CheckInMode: "browser_action", CheckInAt: "09:00", Timezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.PutCredential(context.Background(), id, "access_token", []byte("token"), 0); err != nil {
		t.Fatal(err)
	}
	r := newTestRunner(store, sub2api.New(site.Client()), sub2BrowserSolver{&balance, t})
	job, err := r.Enqueue(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	finished := awaitJob(t, r, job.ID)
	if finished.Status != JobSucceeded || finished.Attempts != 2 {
		t.Fatalf("runner: %+v", finished)
	}
	rt, _, err := store.GetAccountRuntimeState(context.Background(), id)
	if err != nil || rt.LastCheckInDate == "" {
		t.Fatalf("check-in marker not persisted in runtime_state: %+v err=%v", rt, err)
	}
}
