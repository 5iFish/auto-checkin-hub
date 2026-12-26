package solver

import (
	"bytes"
	"net/url"
	"strings"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/llm"
)

// loopGuard encapsulates consecutive failure/retry/unverified-done counters
// so the FSM stops early instead of burning step budget on static or broken loops.
type loopGuard struct {
	consecutiveVLMFailures         int
	lastVLMErr                     *ClassifiedError
	consecutiveUnverifiedDone      int
	consecutiveStaticRetries       int
	lastRetryStep                  int
	lastRetryState                 browser.State
	lastRetryImage                 []byte
	lastRetryTree                  string
	consecutiveNoProgressScrolls   int
	stalledScrollDir               string
	pendingScrollDir               string
	pendingScrollURL               string
	pendingScrollImage             []byte
	pendingScrollTree              string
	pendingScrollAlreadyCountedDir string
}

func (g *loopGuard) recordVLMFailure(category string) (int, *ClassifiedError, bool) {
	g.consecutiveVLMFailures++
	g.lastVLMErr = &ClassifiedError{
		Category: category,
		Message:  vlmErrorMessage(category),
	}
	return g.consecutiveVLMFailures, g.lastVLMErr, g.consecutiveVLMFailures >= maxConsecutiveVLMFailures
}

func (g *loopGuard) resetVLMFailures() {
	g.consecutiveVLMFailures = 0
	g.lastVLMErr = nil
}

func (g *loopGuard) lastVLMError() *ClassifiedError {
	return g.lastVLMErr
}

// recordActionOutcome updates static-retry detection on non-challenge pages.
// It returns (true, count) when the VLM repeats retry on an identical page
// without ever executing a check-in action.
func (g *loopGuard) recordActionOutcome(step int, state browser.State, snapshot browser.Snapshot, action llm.Action, actionExecuted bool) (bool, int) {
	if action == llm.ActionRetry && !state.Challenge {
		// SPA content can change without a navigation. Compare the redacted
		// snapshot, excluding the per-snapshot nonce and generation.
		if g.lastRetryStep == step-1 &&
			g.lastRetryState.URL == state.URL &&
			g.lastRetryState.DocumentStatus == state.DocumentStatus &&
			g.lastRetryState.Ready == state.Ready &&
			g.lastRetryState.LoginRequired == state.LoginRequired &&
			g.lastRetryState.TOTPRequired == state.TOTPRequired &&
			g.lastRetryTree == snapshot.SanitizedTree &&
			bytes.Equal(g.lastRetryImage, snapshot.Image) {
			g.consecutiveStaticRetries++
		} else {
			g.consecutiveStaticRetries = 1
		}
		g.lastRetryStep, g.lastRetryState = step, state
		g.lastRetryImage, g.lastRetryTree = snapshot.Image, snapshot.SanitizedTree
		if g.consecutiveStaticRetries >= maxConsecutiveStaticRetries && !actionExecuted {
			return true, g.consecutiveStaticRetries
		}
		return false, g.consecutiveStaticRetries
	}
	g.consecutiveStaticRetries = 0
	g.lastRetryImage, g.lastRetryTree = nil, ""
	return false, 0
}

func (g *loopGuard) staticRetryLimitReached() bool {
	return g.consecutiveStaticRetries >= maxConsecutiveStaticRetries
}

func (g *loopGuard) recordUnverifiedDone() bool {
	g.consecutiveUnverifiedDone++
	return g.consecutiveUnverifiedDone >= maxConsecutiveUnverifiedDone
}

func (g *loopGuard) resetUnverifiedDone() {
	g.consecutiveUnverifiedDone = 0
}

// recordScrollExecuted records an executed scroll action.
// When the browser reports exact scroll displacement via ScrollStateReporter:
//   - moved == true resets stall counters (while still comparing snapshots if desired? No, real DOM scroll moved -> progress!).
//   - moved == false immediately increments the no-progress scroll counter so the next VLM prompt gets ScrollStalledDirection (or stops immediately on the 2nd stall).
//
// When outcome == nil (e.g. mock sessions without ScrollStateReporter), it stores the pre-scroll snapshot for comparison against the next snapshot in evaluateScrollProgress.
func (g *loopGuard) recordScrollExecuted(dir string, state browser.State, snapshot browser.Snapshot, outcome *browser.ScrollOutcome, actionExecuted bool) (stop bool, count int) {
	dir = strings.ToLower(strings.TrimSpace(dir))
	if dir == "" {
		dir = "down"
	}
	if outcome != nil {
		if outcome.Moved {
			g.resetScrollStall()
			return false, 0
		}
		g.consecutiveNoProgressScrolls++
		g.stalledScrollDir = dir
		g.pendingScrollDir = ""
		g.pendingScrollURL = ""
		g.pendingScrollImage = nil
		g.pendingScrollTree = ""
		g.pendingScrollAlreadyCountedDir = dir
		if g.consecutiveNoProgressScrolls >= maxConsecutiveNoProgressScrolls && !actionExecuted {
			return true, g.consecutiveNoProgressScrolls
		}
		return false, g.consecutiveNoProgressScrolls
	}
	g.pendingScrollDir = dir
	g.pendingScrollURL = state.URL
	g.pendingScrollImage = snapshot.Image
	g.pendingScrollTree = snapshot.SanitizedTree
	g.pendingScrollAlreadyCountedDir = ""
	return false, g.consecutiveNoProgressScrolls
}

// evaluateScrollProgress compares the newly captured snapshot against the pre-scroll
// snapshot when the browser did not provide a ScrollStateReporter outcome.
func (g *loopGuard) evaluateScrollProgress(state browser.State, snapshot browser.Snapshot, actionExecuted bool) (stop bool, dir string, count int) {
	if g.pendingScrollDir == "" {
		return false, g.stalledScrollDir, g.consecutiveNoProgressScrolls
	}
	prevDir := g.pendingScrollDir
	unchanged := g.pendingScrollURL == state.URL &&
		g.pendingScrollTree == snapshot.SanitizedTree &&
		bytes.Equal(g.pendingScrollImage, snapshot.Image)
	g.pendingScrollDir = ""
	g.pendingScrollURL = ""
	g.pendingScrollImage = nil
	g.pendingScrollTree = ""
	if unchanged {
		g.consecutiveNoProgressScrolls++
		g.stalledScrollDir = prevDir
		if g.consecutiveNoProgressScrolls >= maxConsecutiveNoProgressScrolls && !actionExecuted {
			return true, g.stalledScrollDir, g.consecutiveNoProgressScrolls
		}
		return false, g.stalledScrollDir, g.consecutiveNoProgressScrolls
	}
	g.resetScrollStall()
	return false, "", 0
}

func (g *loopGuard) stalledDirection() string {
	return g.stalledScrollDir
}

func (g *loopGuard) resetScrollStall() {
	g.consecutiveNoProgressScrolls = 0
	g.stalledScrollDir = ""
	g.pendingScrollDir = ""
	g.pendingScrollURL = ""
	g.pendingScrollImage = nil
	g.pendingScrollTree = ""
	g.pendingScrollAlreadyCountedDir = ""
}

func reloadURL(currentURL, fallbackURL string, allowedOrigins []string) string {
	candidate := strings.TrimSpace(currentURL)
	if candidate == "" || !browser.AllowedURL(candidate, allowedOrigins) {
		return fallbackURL
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return fallbackURL
	}
	q := parsed.Query()
	if q.Has("__cf_chl_rt_tk") {
		q.Del("__cf_chl_rt_tk")
		parsed.RawQuery = q.Encode()
	}
	return parsed.String()
}

func sameURLPath(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) &&
		strings.EqualFold(ua.Host, ub.Host) &&
		strings.TrimRight(ua.Path, "/") == strings.TrimRight(ub.Path, "/")
}

func vlmErrorMessage(category string) string {
	switch llm.ErrorCategory(category) {
	case llm.ErrCategoryTimeout:
		return "视觉模型请求超时"
	case llm.ErrCategoryMaxTokensExhausted:
		return "视觉模型输出被 max_tokens 截断"
	case llm.ErrCategoryHTTP4xx:
		return "视觉模型返回客户端错误"
	case llm.ErrCategoryHTTP5xx:
		return "视觉模型返回服务端错误"
	case llm.ErrCategoryParseError:
		return "视觉模型响应解析失败"
	case llm.ErrCategoryInvalidAction:
		return "视觉模型返回非法动作"
	case llm.ErrCategoryNetworkError:
		return "视觉模型网络请求失败"
	default:
		return "所有视觉模型均不可用或返回非法动作"
	}
}
