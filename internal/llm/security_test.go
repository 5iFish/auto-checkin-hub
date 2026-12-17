package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProbeRejectsImageIgnoringEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writeDecision(w, `{"action":"click_mark","mark_id":1}`) }))
	defer server.Close()
	client, err := NewClient([]Provider{{Name: "text-only", BaseURL: server.URL, Model: "mock", Enabled: true}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.TestProvider(context.Background(), ""); err == nil {
		t.Fatal("固定答案通过了视觉自检")
	}
}

func TestRedirectDoesNotExfiltrateImageOrKey(t *testing.T) {
	var calls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer destination.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	c, err := NewClient([]Provider{{Name: "redirect", BaseURL: server.URL, Model: "mock", Enabled: true, APIKey: "test-key"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Decide(context.Background(), DecisionRequest{Image: []byte("image")}); err == nil {
		t.Fatal("接受重定向")
	}
	if calls.Load() != 0 {
		t.Fatal("图片被发送到重定向来源")
	}
}

func TestStrictActionFieldsAndSafePrompt(t *testing.T) {
	for _, raw := range []string{`{"action":"click"}`, `{"action":"drag","x":0,"y":0,"x2":5}`, `{"action":"click_mark","mark_id":null}`, `{"action":"done","script":"alert(1)"}`, `{"action":"done"}{"action":"failed"}`, `{"action":"click","action":"done"}`} {
		if _, err := ParseDecision(raw); err == nil {
			t.Errorf("接受非法动作 %s", raw)
		}
	}
	payload, err := makePayload("mock", DecisionRequest{Image: []byte("image"), URL: "https://example.test/private-token", Challenge: "private-token", Marks: []ElementMark{{ID: 1, Tag: "private-token", Text: "private-token"}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "private-token") {
		t.Fatal("自由文本进入提示词")
	}
}

func TestBlockResponseAndEndpointForms(t *testing.T) {
	text, err := responseContent([]byte(`{"choices":[{"message":{"content":[{"type":"text","text":"{\"action\":\"done\"}"}]}}]}`))
	if err != nil || text != `{"action":"done"}` {
		t.Fatalf("%s %v", text, err)
	}
	for _, raw := range []string{`{}`, `{"choices":[{"message":{"content":123}}]}`} {
		if _, err := responseContent([]byte(raw)); err == nil {
			t.Fatalf("接受 %s", raw)
		}
	}
	endpoint, err := endpointURL("http://127.0.0.1:1/v1/chat/completions")
	if err != nil || endpoint != "http://127.0.0.1:1/v1/chat/completions" {
		t.Fatalf("%s %v", endpoint, err)
	}
	if _, err := NewClient([]Provider{{Name: "disabled"}}, Options{}); err == nil {
		t.Fatal("没有启用模型")
	}
	if _, err := NewClient([]Provider{{Enabled: true}}, Options{}); err == nil {
		t.Fatal("空模型配置")
	}
	if err := validateRequest(DecisionRequest{Image: []byte("x"), MIMEType: "text/html"}); err == nil {
		t.Fatal("不支持的图片类型")
	}
	if err := validateRequest(DecisionRequest{Image: []byte("x"), Marks: make([]ElementMark, 501)}); err == nil {
		t.Fatal("元素超限")
	}
}

// 挑战待完成时的提示词不得携带任何页面自由文本或凭据，只给出固定的验证指引。
func TestChallengePendingPromptIsFixedAndCarriesNoPageText(t *testing.T) {
	raw, err := makePayload("mock", DecisionRequest{Image: []byte("image"), Challenge: "browser_action", ChallengePending: true})
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "Verify you are human") || !strings.Contains(text, "click (x,y)") {
		t.Fatalf("挑战待完成时必须给出固定验证指引: %s", text)
	}
	if strings.Contains(text, "private-token") {
		t.Fatal("自由文本进入提示词")
	}
	rawOff, err := makePayload("mock", DecisionRequest{Image: []byte("image"), Challenge: "browser_action"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawOff), "Verify you are human") {
		t.Fatal("未确认挑战待完成时不应注入验证指引")
	}
}
