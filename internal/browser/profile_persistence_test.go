package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

func TestPersistentProfileStorageAndNativeFingerprint(t *testing.T) {
	bin, found := launcher.LookPath()
	if !found {
		t.Skip("browser-backed profile verification skipped: Chromium/Chrome unavailable")
	}
	headful := runtime.GOOS == "linux"
	if headful {
		for _, executable := range []string{"Xvfb", "xvfb-run"} {
			if _, err := exec.LookPath(executable); err != nil {
				t.Skipf("browser-backed profile verification skipped: headed mode requires %s", executable)
			}
		}
	}

	var headerMu sync.Mutex
	var lastHeaders http.Header
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headerMu.Lock()
		lastHeaders = r.Header.Clone()
		headerMu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>profile check</title><body>profile verification</body></html>")
	}))
	defer site.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dataDir := t.TempDir()
	manager := NewManager(Config{DataDir: dataDir, Binary: bin, Headful: headful, Stealth: true, AutoResidentAccountIDs: []int64{8, 10}})
	allowed := []string{site.URL}
	first, err := manager.Open(ctx, OpenOptions{AccountID: 8, ProfileKey: "account:openminds", AllowedOrigins: allowed})
	if err != nil {
		t.Fatal(err)
	}
	firstSession := testRodSession(first)
	if err := first.Navigate(ctx, site.URL); err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	if _, err := firstSession.page.Context(ctx).Eval(`async () => {
		localStorage.setItem("profile-owner", "openminds");
		const database = await new Promise((resolve, reject) => {
			const request = indexedDB.open("ach-profile-verification", 1);
			request.onupgradeneeded = () => request.result.createObjectStore("state");
			request.onsuccess = () => resolve(request.result);
			request.onerror = () => reject(request.error);
		});
		await new Promise((resolve, reject) => {
			const transaction = database.transaction("state", "readwrite");
			transaction.objectStore("state").put("openminds", "owner");
			transaction.oncomplete = resolve;
			transaction.onerror = () => reject(transaction.error);
		});
		database.close();
		return true;
	}`); err != nil {
		_ = first.Close()
		t.Fatalf("seed profile storage: %v", err)
	}
	if err := firstSession.page.Context(ctx).SetCookies([]*proto.NetworkCookieParam{{
		Name: "cf_clearance", Value: "persistent-openminds", Domain: "127.0.0.1", Path: "/", HTTPOnly: true,
		Expires: proto.TimeSinceEpoch(float64(time.Now().Add(24 * time.Hour).Unix())),
	}}); err != nil {
		_ = first.Close()
		t.Fatalf("seed persistent profile cookie: %v", err)
	}
	fingerprintBefore, err := browserFingerprint(firstSession, ctx)
	if err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	if err := validateNativeFingerprint(fingerprintBefore); err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	if err := assertLanguageHeader(t, fingerprintBefore, &headerMu, &lastHeaders); err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first profile cleanly: %v", err)
	}

	second, err := manager.Open(ctx, OpenOptions{AccountID: 8, ProfileKey: "account:openminds", AllowedOrigins: allowed})
	if err != nil {
		t.Fatal(err)
	}
	secondSession := testRodSession(second)
	if err := second.Navigate(ctx, site.URL); err != nil {
		_ = second.Close()
		t.Fatal(err)
	}
	fingerprintAfter, err := browserFingerprint(secondSession, ctx)
	if err != nil {
		_ = second.Close()
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fingerprintBefore, fingerprintAfter) {
		_ = second.Close()
		t.Fatalf("fingerprint changed across profile restarts: before=%v after=%v", fingerprintBefore, fingerprintAfter)
	}
	stored, err := readProfileStorage(secondSession, ctx)
	if err != nil {
		_ = second.Close()
		t.Fatal(err)
	}
	if stored["localStorage"] != "openminds" || stored["indexedDB"] != "openminds" {
		_ = second.Close()
		t.Fatalf("same-account profile storage did not survive restart: %v", stored)
	}
	cookies, err := second.Cookies(ctx, allowed)
	if err != nil {
		_ = second.Close()
		t.Fatal(err)
	}
	if !hasPersistentClearance(cookies) {
		_ = second.Close()
		t.Fatalf("persistent HttpOnly clearance cookie did not survive restart: %v", cookies)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("close reopened profile cleanly: %v", err)
	}

	third, err := manager.Open(ctx, OpenOptions{AccountID: 10, ProfileKey: "account:xingchi_zt", AllowedOrigins: allowed})
	if err != nil {
		t.Fatal(err)
	}
	thirdSession := testRodSession(third)
	if err := third.Navigate(ctx, site.URL); err != nil {
		_ = third.Close()
		t.Fatal(err)
	}
	isolated, err := readProfileStorage(thirdSession, ctx)
	if err != nil {
		_ = third.Close()
		t.Fatal(err)
	}
	if isolated["cookie"] != "" || isolated["localStorage"] != "" || isolated["indexedDB"] != "" {
		_ = third.Close()
		t.Fatalf("second account inherited first account storage: %v", isolated)
	}
	otherCookies, err := third.Cookies(ctx, allowed)
	if err != nil {
		_ = third.Close()
		t.Fatal(err)
	}
	if hasPersistentClearance(otherCookies) {
		_ = third.Close()
		t.Fatalf("second account inherited first account cookies: %v", otherCookies)
	}
	thirdFingerprint, err := browserFingerprint(thirdSession, ctx)
	if err != nil {
		_ = third.Close()
		t.Fatal(err)
	}
	if err := validateNativeFingerprint(thirdFingerprint); err != nil {
		_ = third.Close()
		t.Fatalf("second account fingerprint invalid: %v", err)
	}
	firstProfileDir, err := ProfilePath(dataDir, "account:openminds")
	if err != nil {
		_ = third.Close()
		t.Fatal(err)
	}
	thirdProfileDir, err := ProfilePath(dataDir, "account:xingchi_zt")
	if err != nil {
		_ = third.Close()
		t.Fatal(err)
	}
	seedFirst, err := os.ReadFile(filepath.Join(firstProfileDir, fingerprintSeedFile))
	if err != nil {
		_ = third.Close()
		t.Fatalf("read first account fingerprint seed: %v", err)
	}
	seedThird, err := os.ReadFile(filepath.Join(thirdProfileDir, fingerprintSeedFile))
	if err != nil {
		_ = third.Close()
		t.Fatalf("read second account fingerprint seed: %v", err)
	}
	t.Logf("per-account seeds: openminds=%s xingchi_zt=%s", strings.TrimSpace(string(seedFirst)), strings.TrimSpace(string(seedThird)))
	if err := third.Close(); err != nil {
		t.Fatalf("close isolated profile cleanly: %v", err)
	}
}

func browserFingerprint(session *rodSession, ctx context.Context) (map[string]any, error) {
	result, err := session.page.Context(ctx).Eval(`async () => {
		const userAgentData = navigator.userAgentData;
		const highEntropy = userAgentData ? await userAgentData.getHighEntropyValues(["architecture", "bitness", "platformVersion", "uaFullVersion"]) : null;
		const canvas = document.createElement("canvas");
		canvas.width = 16;
		canvas.height = 16;
		const canvasContext = canvas.getContext("2d");
		if (canvasContext) {
			canvasContext.fillStyle = "#284b63";
			canvasContext.fillRect(1, 1, 13, 11);
			canvasContext.font = "12px sans-serif";
			canvasContext.fillText("Orca", 2, 12);
		}
		const canvasValue = canvasContext ? canvas.toDataURL() : null;
		const gl = document.createElement("canvas").getContext("webgl");
		const debugInfo = gl && gl.getExtension("WEBGL_debug_renderer_info");
		const audio = typeof OfflineAudioContext === "function" ? new OfflineAudioContext(1, 256, 44100) : null;
		let audioValue = null;
		if (audio) {
			const oscillator = audio.createOscillator();
			const compressor = audio.createDynamicsCompressor();
			oscillator.connect(compressor);
			compressor.connect(audio.destination);
			oscillator.start(0);
			const rendered = await audio.startRendering();
			const samples = rendered.getChannelData(0);
			let sum = 0;
			for (let index = 0; index < samples.length; index++) sum += Math.abs(samples[index]);
			audioValue = {sampleRate: rendered.sampleRate, signature: sum.toPrecision(12)};
		}
		return {
			webdriver: navigator.webdriver,
			ua: navigator.userAgent,
			brands: userAgentData ? userAgentData.brands : null,
			highEntropy,
			platform: navigator.platform,
			language: navigator.language,
			languages: navigator.languages,
			timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
			screen: {width: screen.width, height: screen.height, availWidth: screen.availWidth, availHeight: screen.availHeight, colorDepth: screen.colorDepth},
			window: {innerWidth, innerHeight, outerWidth, outerHeight, devicePixelRatio},
			hardwareConcurrency: navigator.hardwareConcurrency,
			deviceMemory: navigator.deviceMemory || null,
			webgl: gl ? {vendor: gl.getParameter(debugInfo ? debugInfo.UNMASKED_VENDOR_WEBGL : gl.VENDOR), renderer: gl.getParameter(debugInfo ? debugInfo.UNMASKED_RENDERER_WEBGL : gl.RENDERER)} : null,
			canvas: canvasValue,
			audio: audioValue
		};
	}`)
	if err != nil {
		return nil, err
	}
	var fingerprint map[string]any
	if err := json.Unmarshal([]byte(result.Value.JSON("", "")), &fingerprint); err != nil {
		return nil, err
	}
	return fingerprint, nil
}

func validateNativeFingerprint(fingerprint map[string]any) error {
	ua, ok := fingerprint["ua"].(string)
	if !ok || !strings.Contains(ua, "Chrome/") || strings.Contains(ua, "HeadlessChrome") {
		return fmt.Errorf("unexpected headed native user agent: %v", fingerprint["ua"])
	}
	if webdriver, ok := fingerprint["webdriver"].(bool); !ok || webdriver {
		return fmt.Errorf("navigator.webdriver was not suppressed by launch configuration: %v", fingerprint["webdriver"])
	}
	platform, ok := fingerprint["platform"].(string)
	if !ok || platform == "" {
		return fmt.Errorf("browser platform is missing: %v", fingerprint["platform"])
	}
	language, ok := fingerprint["language"].(string)
	if !ok || language == "" {
		return fmt.Errorf("browser language is missing: %v", fingerprint["language"])
	}
	if timezone, ok := fingerprint["timezone"].(string); !ok || timezone == "" {
		return fmt.Errorf("browser timezone is missing: %v", fingerprint["timezone"])
	}
	screen, ok := fingerprint["screen"].(map[string]any)
	window, windowOK := fingerprint["window"].(map[string]any)
	screenWidth, screenWidthOK := screen["width"].(float64)
	screenHeight, screenHeightOK := screen["height"].(float64)
	outerWidth, outerWidthOK := window["outerWidth"].(float64)
	outerHeight, outerHeightOK := window["outerHeight"].(float64)
	innerWidth, innerWidthOK := window["innerWidth"].(float64)
	innerHeight, innerHeightOK := window["innerHeight"].(float64)
	if !ok || !windowOK || !screenWidthOK || !screenHeightOK || !outerWidthOK || !outerHeightOK || !innerWidthOK || !innerHeightOK ||
		innerWidth != 1280 || innerHeight != 900 ||
		screenWidth < outerWidth || outerWidth < innerWidth ||
		screenHeight < outerHeight || outerHeight < innerHeight {
		return fmt.Errorf("screen/outer/inner dimensions are inconsistent: screen=%v window=%v", fingerprint["screen"], fingerprint["window"])
	}
	if brands, ok := fingerprint["brands"].([]any); ok {
		match := regexp.MustCompile(`Chrome/(\d+)`).FindStringSubmatch(ua)
		if len(match) != 2 {
			return fmt.Errorf("unable to read Chrome major version from user agent %q", ua)
		}
		consistent := false
		for _, rawBrand := range brands {
			brand, _ := rawBrand.(map[string]any)
			name, _ := brand["brand"].(string)
			version, _ := brand["version"].(string)
			if (name == "Chromium" || name == "Google Chrome") && strings.Split(version, ".")[0] == match[1] {
				consistent = true
			}
		}
		if !consistent {
			return fmt.Errorf("UA Client Hint brands do not match native UA version: ua=%q brands=%v", ua, brands)
		}
	}
	if canvas, ok := fingerprint["canvas"].(string); ok && canvas == "" {
		return fmt.Errorf("native canvas fingerprint is empty")
	}
	if webgl, ok := fingerprint["webgl"].(map[string]any); ok {
		vendor, _ := webgl["vendor"].(string)
		renderer, _ := webgl["renderer"].(string)
		if vendor == "" || renderer == "" {
			return fmt.Errorf("native WebGL values are incomplete: %v", webgl)
		}
		if strings.Contains(strings.ToLower(vendor+" "+renderer), "swiftshader") {
			return fmt.Errorf("WebGL leaked SwiftShader software renderer: %v", webgl)
		}
	}
	return nil
}

func assertLanguageHeader(t *testing.T, fingerprint map[string]any, mu *sync.Mutex, headers *http.Header) error {
	t.Helper()
	mu.Lock()
	requestLanguage := headers.Get("Accept-Language")
	requestUA := headers.Get("User-Agent")
	mu.Unlock()
	language, _ := fingerprint["language"].(string)
	userAgent, _ := fingerprint["ua"].(string)
	if !strings.HasPrefix(strings.ToLower(requestLanguage), strings.ToLower(language)) {
		return fmt.Errorf("Accept-Language %q conflicts with navigator.language %q", requestLanguage, language)
	}
	if requestUA != userAgent {
		return fmt.Errorf("request UA %q conflicts with navigator.userAgent %q", requestUA, userAgent)
	}
	return nil
}

func readProfileStorage(session *rodSession, ctx context.Context) (map[string]string, error) {
	result, err := session.page.Context(ctx).Eval(`async () => {
		const database = await new Promise((resolve, reject) => {
			const request = indexedDB.open("ach-profile-verification", 1);
			request.onupgradeneeded = () => request.result.createObjectStore("state");
			request.onsuccess = () => resolve(request.result);
			request.onerror = () => reject(request.error);
		});
		const indexedDBValue = await new Promise((resolve, reject) => {
			const transaction = database.transaction("state", "readonly");
			const request = transaction.objectStore("state").get("owner");
			request.onsuccess = () => resolve(request.result || "");
			request.onerror = () => reject(request.error);
		});
		database.close();
		return {
			cookie: document.cookie,
			localStorage: localStorage.getItem("profile-owner") || "",
			indexedDB: indexedDBValue
		};
	}`)
	if err != nil {
		return nil, err
	}
	var stored map[string]string
	if err := json.Unmarshal([]byte(result.Value.JSON("", "")), &stored); err != nil {
		return nil, err
	}
	return stored, nil
}

func hasPersistentClearance(cookies []Cookie) bool {
	for _, cookie := range cookies {
		if cookie.Name == "cf_clearance" && cookie.Value == "persistent-openminds" && cookie.HTTPOnly {
			return true
		}
	}
	return false
}
