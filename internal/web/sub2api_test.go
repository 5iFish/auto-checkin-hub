package web

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/5iFish/auto-checkin-hub/internal/auth"
	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/provider/newapi"
	"github.com/5iFish/auto-checkin-hub/internal/provider/sub2api"
)

func TestSystemInfoAdvertisesBothProviders(t *testing.T) {
	authenticator, err := auth.New(auth.Config{AdminToken: "system-test", SessionKey: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	token, err := authenticator.Login("system-test", "")
	if err != nil {
		t.Fatal(err)
	}
	registry := provider.NewRegistry(newapi.New(nil), sub2api.New(nil))
	handler := New(config.Default(), nil, authenticator, registry.All())
	response := doRequest(handler, http.MethodGet, "/api/v1/system/info", token, nil)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"providers":["newapi","sub2api"]`) || !strings.Contains(response.Body.String(), `"automatic_refresh":true`) {
		t.Fatalf("system info: %d %s", response.Code, response.Body.String())
	}
	page := doRequest(handler, http.MethodGet, "/", "", nil)
	for _, value := range []string{`value="sub2api"`, `value="browser_action"`, `name="refresh_token"`, `name="checkin_path"`} {
		if !strings.Contains(page.Body.String(), value) {
			t.Errorf("missing console control %s", value)
		}
	}
}
