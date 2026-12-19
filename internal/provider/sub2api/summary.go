package sub2api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

type parsedUsageMetrics struct {
	Calls            int64
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
	CacheTokens      int64
	CostUSD          float64
	HasCost          bool
}

func parseUsageMetrics(value any, single bool) parsedUsageMetrics {
	object, _ := value.(map[string]any)
	if object == nil {
		return parsedUsageMetrics{}
	}
	calls := valueInt64(lookupShallow(object, "calls", "requests", "request_count", "total_requests", "count"))
	if single && calls == 0 {
		calls = 1
	}
	input := valueInt64(lookupShallow(object, "prompt_tokens", "input_tokens", "total_input_tokens"))
	output := valueInt64(lookupShallow(object, "completion_tokens", "output_tokens", "total_output_tokens"))
	cacheRead := valueInt64(lookupShallow(object, "cache_tokens", "cached_tokens", "cache_read_tokens", "cache_read_input_tokens", "total_cache_read_tokens"))
	cacheCreate := valueInt64(lookupShallow(object, "cache_creation_tokens", "cache_creation_input_tokens", "total_cache_creation_tokens"))
	total := valueInt64(lookupShallow(object, "total_tokens", "tokens", "token_count"))

	prompt := input
	if total > 0 {
		if input+output < total && (cacheRead > 0 || cacheCreate > 0) {
			prompt = total - output
		}
	} else {
		if cacheRead > 0 || cacheCreate > 0 {
			prompt = input + cacheRead + cacheCreate
		}
		total = prompt + output
	}
	if prompt < cacheRead {
		prompt = cacheRead
		if total < prompt+output {
			total = prompt + output
		}
	}

	costVal := lookupShallow(object, "actual_cost", "total_actual_cost", "cost_usd", "total_cost", "cost")
	costUSD := valueFloat(costVal)
	return parsedUsageMetrics{
		Calls:            calls,
		PromptTokens:     prompt,
		CompletionTokens: output,
		TotalTokens:      total,
		CacheTokens:      cacheRead,
		CostUSD:          costUSD,
		HasCost:          costVal != nil,
	}
}

func (p *Provider) GetUsageSummary(ctx context.Context, session provider.Session, query provider.UsageWindowQuery) (provider.SiteUsageSummary, error) {
	if err := p.ensureSession(ctx, session); err != nil {
		return provider.SiteUsageSummary{}, err
	}
	bucketSeconds := query.BucketSeconds
	if bucketSeconds <= 0 {
		bucketSeconds = 86400
	}
	maxPages := query.MaxPages
	if maxPages < 1 {
		maxPages = 20
	}
	loc := time.UTC
	tzName := "UTC"
	if query.Timezone != "" {
		if loaded, err := time.LoadLocation(query.Timezone); err == nil {
			loc = loaded
			tzName = query.Timezone
		}
	}
	startTime := time.Unix(query.Start, 0).In(loc)
	endTime := time.Unix(query.End, 0).In(loc)
	granularity := "day"
	if query.Window == "24h" || bucketSeconds <= 3600 {
		granularity = "hour"
	}

	dashQuery := url.Values{
		"start_date":     {startTime.Format("2006-01-02")},
		"end_date":       {endTime.Format("2006-01-02")},
		"start_time":     {startTime.UTC().Format(time.RFC3339)},
		"end_time":       {endTime.UTC().Format(time.RFC3339)},
		"timezone":       {tzName},
		"granularity":    {granularity},
		"include_trend":  {"true"},
		"include_models": {"true"},
	}

	var (
		hasTotals      bool
		hasModels      bool
		hasTrend       bool
		totals         provider.UsageTotals
		costKnown      bool
		modelsMap      = map[string]*provider.ModelUsage{}
		bucketMap      = map[int64]map[string]int64{}
		aggregateTrend string
		rawTrendRows   []any
		hasModelTrend  bool
		truncated      bool
	)

	addModel := func(name string, m parsedUsageMetrics) {
		if strings.TrimSpace(name) == "" {
			name = "未知模型"
		}
		entry := modelsMap[name]
		if entry == nil {
			entry = &provider.ModelUsage{Model: name}
			modelsMap[name] = entry
		}
		entry.Calls += m.Calls
		entry.PromptTokens += m.PromptTokens
		entry.CompletionTokens += m.CompletionTokens
		entry.TotalTokens += m.TotalTokens
		entry.CacheTokens += m.CacheTokens
		entry.CostUSD += m.CostUSD
		entry.Quota += int64(math.Round(m.CostUSD * 1_000_000))
	}

	extractModelList := func(raw any) bool {
		items, ok := raw.([]any)
		if !ok {
			return false
		}
		for _, item := range items {
			obj, _ := item.(map[string]any)
			if obj == nil {
				continue
			}
			name := valueString(lookupShallow(obj, "model", "model_name", "name"))
			m := parseUsageMetrics(obj, false)
			if name == "" && m.TotalTokens == 0 && m.Calls == 0 {
				continue
			}
			addModel(name, m)
			if m.HasCost {
				costKnown = true
			}
		}
		return true
	}

	parseTrend := func(rows []any) {
		for _, row := range rows {
			obj, _ := row.(map[string]any)
			if obj == nil {
				continue
			}
			at := rowTime(obj)
			if at.IsZero() {
				continue
			}
			ts := at.Unix()
			if query.Start > 0 && query.End > 0 && (ts < query.Start-86400 || ts > query.End+86400) {
				continue
			}
			b := provider.AlignBucket(ts, bucketSeconds, query.BucketOffset)
			if breakdown, ok := lookupShallow(obj, "models", "model_breakdown", "by_model").([]any); ok && len(breakdown) > 0 {
				for _, child := range breakdown {
					co, _ := child.(map[string]any)
					if co == nil {
						continue
					}
					mName := valueString(lookupShallow(co, "model", "model_name", "name"))
					if mName == "" {
						mName = "未知模型"
					}
					cm := parseUsageMetrics(co, false)
					if cm.TotalTokens > 0 {
						if bucketMap[b] == nil {
							bucketMap[b] = map[string]int64{}
						}
						bucketMap[b][mName] += cm.TotalTokens
						hasModelTrend = true
					}
				}
				continue
			}
			if mName := valueString(lookupShallow(obj, "model", "model_name")); mName != "" {
				cm := parseUsageMetrics(obj, false)
				if cm.TotalTokens > 0 {
					if bucketMap[b] == nil {
						bucketMap[b] = map[string]int64{}
					}
					bucketMap[b][mName] += cm.TotalTokens
					hasModelTrend = true
				}
			}
		}
	}

	// 1. Try snapshot-v2 first; fall back to dedicated endpoints on non-auth/non-challenge errors.
	if raw, res, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/v1/usage/dashboard/snapshot-v2?"+dashQuery.Encode(), nil); err == nil {
		obj := decodeMap(raw)
		if statsObj, ok := obj["stats"].(map[string]any); ok {
			m := parseUsageMetrics(statsObj, false)
			totals = metricsToTotals(m)
			costKnown = m.HasCost || totals.TotalTokens == 0
			hasTotals = true
		} else if lookupShallow(obj, "total_tokens", "total_requests", "requests", "tokens", "input_tokens", "total_input_tokens") != nil {
			m := parseUsageMetrics(obj, false)
			totals = metricsToTotals(m)
			costKnown = m.HasCost || totals.TotalTokens == 0
			hasTotals = true
		}
		if extractModelList(lookupShallow(obj, "models", "model_stats", "by_model")) {
			hasModels = true
		}
		if rows, ok := lookupShallow(obj, "trend", "series").([]any); ok {
			rawTrendRows = rows
			hasTrend = true
			parseTrend(rows)
		}
	} else if isChallengeError(err) || statusCode(err, res) == http.StatusUnauthorized {
		return provider.SiteUsageSummary{}, err
	}

	// 2. Fill missing parts from dedicated dashboard endpoints.
	if !hasTotals {
		if raw, res, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/v1/usage/dashboard/stats?"+dashQuery.Encode(), nil); err == nil {
			obj := decodeMap(raw)
			m := parseUsageMetrics(obj, false)
			totals = metricsToTotals(m)
			costKnown = m.HasCost || totals.TotalTokens == 0
			hasTotals = true
		} else if isChallengeError(err) || statusCode(err, res) == http.StatusUnauthorized {
			return provider.SiteUsageSummary{}, err
		}
	}
	if !hasModels {
		if raw, res, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/v1/usage/dashboard/models?"+dashQuery.Encode(), nil); err == nil {
			obj := decodeMap(raw)
			if extractModelList(lookupShallow(obj, "models", "items", "list")) {
				hasModels = true
			}
		} else if isChallengeError(err) || statusCode(err, res) == http.StatusUnauthorized {
			return provider.SiteUsageSummary{}, err
		}
	}
	if !hasTrend {
		if raw, res, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/v1/usage/dashboard/trend?"+dashQuery.Encode(), nil); err == nil {
			obj := decodeMap(raw)
			if rows, ok := lookupShallow(obj, "trend", "items", "list", "series").([]any); ok {
				rawTrendRows = rows
				hasTrend = true
				parseTrend(rows)
			}
		} else if isChallengeError(err) || statusCode(err, res) == http.StatusUnauthorized {
			return provider.SiteUsageSummary{}, err
		}
	}

	// 3. Legacy fallback: /api/v1/usage/stats
	if !hasTotals && !hasModels {
		periodKey := map[string]string{"24h": "today", "7d": "week", "30d": "month"}[query.Window]
		if periodKey == "" {
			periodKey = "week"
		}
		legacyQuery := url.Values{
			"period":     {periodKey},
			"start_date": {startTime.Format("2006-01-02")},
			"end_date":   {endTime.Format("2006-01-02")},
			"start_time": {startTime.UTC().Format(time.RFC3339)},
			"end_time":   {endTime.UTC().Format(time.RFC3339)},
			"timezone":   {tzName},
		}
		if raw, res, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/v1/usage/stats?"+legacyQuery.Encode(), nil); err == nil {
			obj := decodeMap(raw)
			m := parseUsageMetrics(obj, false)
			totals = metricsToTotals(m)
			costKnown = m.HasCost || totals.TotalTokens == 0
			hasTotals = true
			if !hasModels && extractModelList(lookupShallow(obj, "models", "by_model")) {
				hasModels = true
			}
		} else if isChallengeError(err) || statusCode(err, res) == http.StatusUnauthorized {
			return provider.SiteUsageSummary{}, err
		}
	}

	// 4. Legacy / per-record fallback: /api/v1/usage only when neither dashboard totals nor models were available.
	if !hasTotals || !hasModels {
		rows, supported, logTruncated, err := p.usageRowsBounded(ctx, session, "/api/v1/usage", startTime.UTC(), endTime.UTC(), maxPages)
		if err != nil {
			return provider.SiteUsageSummary{}, err
		}
		if supported {
			if logTruncated {
				truncated = true
			}
			var logTotals provider.UsageTotals
			logModels := map[string]*provider.ModelUsage{}
			logBuckets := map[int64]map[string]int64{}
			logHasCost := false
			for _, row := range rows {
				obj, _ := row.(map[string]any)
				if obj == nil {
					continue
				}
				at := rowTime(obj)
				ts := int64(0)
				if !at.IsZero() {
					ts = at.Unix()
					if query.Start > 0 && query.End > 0 && (ts < query.Start || ts > query.End) {
						continue
					}
				}
				m := parseUsageMetrics(obj, true)
				if m.HasCost {
					logHasCost = true
				}
				model := valueString(lookupShallow(obj, "model", "model_name"))
				if model == "" {
					model = "未知模型"
				}
				entry := logModels[model]
				if entry == nil {
					entry = &provider.ModelUsage{Model: model}
					logModels[model] = entry
				}
				entry.Calls += m.Calls
				entry.PromptTokens += m.PromptTokens
				entry.CompletionTokens += m.CompletionTokens
				entry.TotalTokens += m.TotalTokens
				entry.CacheTokens += m.CacheTokens
				entry.CostUSD += m.CostUSD
				entry.Quota += int64(math.Round(m.CostUSD * 1_000_000))

				logTotals.Calls += m.Calls
				logTotals.PromptTokens += m.PromptTokens
				logTotals.CompletionTokens += m.CompletionTokens
				logTotals.TotalTokens += m.TotalTokens
				logTotals.CacheTokens += m.CacheTokens
				logTotals.CostUSD += m.CostUSD
				logTotals.Quota += int64(math.Round(m.CostUSD * 1_000_000))

				if ts > 0 && m.TotalTokens > 0 {
					b := provider.AlignBucket(ts, bucketSeconds, query.BucketOffset)
					if logBuckets[b] == nil {
						logBuckets[b] = map[string]int64{}
					}
					logBuckets[b][model] += m.TotalTokens
				}
			}
			if !hasTotals {
				totals = logTotals
				costKnown = logHasCost || totals.TotalTokens == 0
				hasTotals = true
			}
			if !hasModels && len(logModels) > 0 {
				modelsMap = logModels
				hasModels = true
			}
			if !hasModelTrend && len(logBuckets) > 0 {
				bucketMap = logBuckets
				hasModelTrend = true
			}
		}
	}

	// If trend had bucket totals without model breakdown, never fabricate a split:
	// attribute to the sole model if there is only one, otherwise label as site aggregate.
	if !hasModelTrend && len(rawTrendRows) > 0 {
		label := "Sub2API 汇总"
		if len(modelsMap) == 1 {
			for only := range modelsMap {
				label = only
			}
		} else {
			aggregateTrend = label
		}
		for _, row := range rawTrendRows {
			obj, _ := row.(map[string]any)
			if obj == nil {
				continue
			}
			at := rowTime(obj)
			if at.IsZero() {
				continue
			}
			m := parseUsageMetrics(obj, false)
			if m.TotalTokens <= 0 {
				continue
			}
			b := provider.AlignBucket(at.Unix(), bucketSeconds, query.BucketOffset)
			if bucketMap[b] == nil {
				bucketMap[b] = map[string]int64{}
			}
			bucketMap[b][label] += m.TotalTokens
		}
	}

	// Prefer window-scoped model aggregates over /dashboard/stats (which returns
	// all-time account totals on Sub2API deployments) so account totals, model
	// rankings, and KPIs stay strictly consistent within the requested window.
	if hasModels {
		totals = provider.UsageTotals{}
		for _, m := range modelsMap {
			totals.Calls += m.Calls
			totals.PromptTokens += m.PromptTokens
			totals.CompletionTokens += m.CompletionTokens
			totals.TotalTokens += m.TotalTokens
			totals.CacheTokens += m.CacheTokens
			totals.CostUSD += m.CostUSD
			totals.Quota += m.Quota
		}
		if len(modelsMap) == 0 {
			costKnown = true
		}
		hasTotals = true
	}

	if !hasTotals && !hasModels && !hasTrend {
		return provider.SiteUsageSummary{}, errors.New("Sub2API usage summary endpoints are unavailable")
	}

	out := provider.SiteUsageSummary{
		Totals:    totals,
		PerUnit:   1_000_000,
		CostKnown: costKnown,
		Truncated: truncated,
		Models:    make([]provider.ModelUsage, 0, len(modelsMap)),
		Series:    make([]provider.UsageSeriesBucket, 0, len(bucketMap)),
	}
	for _, m := range modelsMap {
		out.Models = append(out.Models, *m)
	}
	sort.Slice(out.Models, func(i, j int) bool {
		a, b := out.Models[i], out.Models[j]
		if a.TotalTokens != b.TotalTokens {
			return a.TotalTokens > b.TotalTokens
		}
		if a.Quota != b.Quota {
			return a.Quota > b.Quota
		}
		return a.Model < b.Model
	})
	for startAt, bm := range bucketMap {
		tokens := make([]provider.UsageModelTokens, 0, len(bm))
		for model, n := range bm {
			if n > 0 {
				tokens = append(tokens, provider.UsageModelTokens{Model: model, Tokens: n, Aggregate: aggregateTrend != "" && model == aggregateTrend})
			}
		}
		sort.Slice(tokens, func(i, j int) bool {
			if tokens[i].Tokens != tokens[j].Tokens {
				return tokens[i].Tokens > tokens[j].Tokens
			}
			return tokens[i].Model < tokens[j].Model
		})
		out.Series = append(out.Series, provider.UsageSeriesBucket{Start: startAt, Tokens: tokens})
	}
	sort.Slice(out.Series, func(i, j int) bool { return out.Series[i].Start < out.Series[j].Start })
	return out, nil
}

func metricsToTotals(m parsedUsageMetrics) provider.UsageTotals {
	return provider.UsageTotals{
		Calls:            m.Calls,
		PromptTokens:     m.PromptTokens,
		CompletionTokens: m.CompletionTokens,
		TotalTokens:      m.TotalTokens,
		CacheTokens:      m.CacheTokens,
		CostUSD:          m.CostUSD,
		Quota:            int64(math.Round(m.CostUSD * 1_000_000)),
	}
}

func (p *Provider) usageRowsBounded(ctx context.Context, session provider.Session, path string, start, end time.Time, maxPages int) ([]any, bool, bool, error) {
	if maxPages < 1 {
		maxPages = 20
	}
	rows := []any{}
	for page := 1; page <= maxPages; page++ {
		q := url.Values{
			"page":       {fmt.Sprint(page)},
			"page_size":  {"100"},
			"start_date": {start.Format("2006-01-02")},
			"end_date":   {end.Format("2006-01-02")},
			"start_time": {start.Format(time.RFC3339)},
			"end_time":   {end.Format(time.RFC3339)},
			"timezone":   {"UTC"},
		}
		raw, response, err := p.authorizedRequest(ctx, session, http.MethodGet, path+"?"+q.Encode(), nil)
		if err != nil {
			if unsupportedStatus(statusCode(err, response)) {
				return nil, false, false, nil
			}
			return nil, false, false, err
		}
		object := decodeMap(raw)
		items, ok := lookupShallow(object, "items", "list", "records", "errors").([]any)
		if !ok {
			return nil, false, false, errors.New("invalid Sub2API usage list")
		}
		rows = append(rows, items...)
		total := valueInt64(object["total"])
		if len(items) == 0 || (total > 0 && int64(len(rows)) >= total) || (total == 0 && len(items) < 100) {
			return rows, true, false, nil
		}
		if page >= maxPages {
			return rows, true, true, nil
		}
	}
	return rows, true, true, nil
}
