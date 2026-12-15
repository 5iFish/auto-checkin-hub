package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAgentBrowserActionsValidationAndRefGuards(t *testing.T) {
	for _, valid := range []string{
		`{"action":"click_ref","ref":"@e1","confidence":0.95}`,
		`{"action":"scroll","direction":"down","pixels":400}`,
		`{"action":"press","key":"Enter"}`,
		`{"action":"fill","ref":"@e2","text":"daily check"}`,
	} {
		d, err := ParseDecision(valid)
		if err != nil || d.Validate() != nil {
			t.Fatalf("expected valid decision %s, got %+v err=%v", valid, d, err)
		}
	}

	for _, invalid := range []string{
		`{"action":"click_ref"}`,
		`{"action":"click_ref","ref":"not-a-ref"}`,
		`{"action":"eval","text":"document.cookie"}`,
		`{"action":"open","text":"https://evil.test"}`,
		`{"action":"scroll","direction":"diagonal","pixels":100}`,
		`{"action":"scroll","direction":"down","pixels":9999}`,
		`{"action":"press","key":"Control+l"}`,
		`{"action":"fill","ref":"@e1","text":"123456"}`,
	} {
		d, err := ParseDecision(invalid)
		if err == nil && d.Validate() == nil {
			t.Errorf("accepted forbidden/invalid decision: %s", invalid)
		}
	}

	// Nonexistent/stale @eN ref rejected by Client.Decide.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "UNTRUSTED_PAGE_SNAPSHOT") {
			t.Errorf("expected untrusted snapshot block in prompt: %s", string(body))
		}
		writeDecision(w, `{"action":"click_ref","ref":"@e9"}`)
	}))
	defer server.Close()
	c, err := NewClient([]Provider{{Name: "p1", BaseURL: server.URL, Model: "vlm", Enabled: true}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Decide(context.Background(), DecisionRequest{
		Image:        []byte("png"),
		Challenge:    "browser_action",
		SnapshotText: "<<<UNTRUSTED_PAGE_SNAPSHOT nonce=abc>>>\n- button \"立即签到\" [ref=e1]\n<<<END_UNTRUSTED_PAGE_SNAPSHOT nonce=abc>>>",
		Refs:         []SnapshotRef{{ID: "e1", Role: "button", Name: "立即签到"}},
	})
	if err == nil || ClassifyError(err) != ErrCategoryInvalidAction {
		t.Fatalf("expected invalid action for nonexistent ref @e9, got %v (cat=%s)", err, ClassifyError(err))
	}
}
