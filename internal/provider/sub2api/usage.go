package sub2api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func (p *Provider) GetUsageStats(ctx context.Context, session provider.Session) (provider.UsageStats, error) {
	stats := provider.UsageStats{FetchedAt: time.Now().UTC(), Health24Hours: make([]int64, 48)}
	if err := p.ensureSession(ctx, session); err != nil {
		return stats, err
	}
	now := stats.FetchedAt
	query := url.Values{"start_date": {now.Add(-30 * 24 * time.Hour).Format("2006-01-02")}, "end_date": {now.Format("2006-01-02")}, "timezone": {"UTC"}, "granularity": {"hour"}, "include_trend": {"true"}}
	successCounts, errorCounts := make([]int64, 48), make([]int64, 48)
	found, timed, explicitHealth := false, false, false
	for _, path := range []string{"/api/v1/usage/dashboard/snapshot-v2", "/api/v1/usage/dashboard/stats", "/api/v1/usage/dashboard/trend"} {
		raw, response, err := p.authorizedRequest(ctx, session, http.MethodGet, path+"?"+query.Encode(), nil)
		if err != nil {
			if isChallengeError(err) || statusCode(err, response) == http.StatusUnauthorized {
				return stats, err
			}
			continue
		}
		object := decodeMap(raw)
		if !found {
			if periods, ok := explicitPeriods(object); ok {
				stats.Last24Hours, stats.Last7Days, stats.Last30Days = periods[0], periods[1], periods[2]
				timed, found = true, true
			}
		}
		if !explicitHealth {
			if buckets, ok := object["health_24_hours"].([]any); ok && len(buckets) == 48 {
				for i, bucket := range buckets {
					stats.Health24Hours[i] = max(0, min(100, valueInt64(bucket)))
				}
				explicitHealth = true
			}
		}
		if !timed {
			if rows, ok := object["trend"].([]any); ok && len(rows) > 0 {
				var periods [3]provider.UsagePeriod
				for _, row := range rows {
					addUsageRow(row, now, &periods, successCounts, false, false)
				}
				stats.Last24Hours, stats.Last7Days, stats.Last30Days = periods[0], periods[1], periods[2]
				timed, found = true, true
			}
		}
	}
	// 老版 stats 按范围查询，不能把累计总量误标为过去 24 小时。
	if !found {
		periods := [3]provider.UsagePeriod{}
		for i, period := range []string{"today", "week", "month"} {
			days := []int{1, 7, 30}[i]
			q := url.Values{"period": {period}, "start_date": {now.Add(-time.Duration(days) * 24 * time.Hour).Format("2006-01-02")}, "end_date": {now.Format("2006-01-02")}, "start_time": {now.Add(-time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)}, "end_time": {now.Format(time.RFC3339)}, "timezone": {"UTC"}}
			raw, response, err := p.authorizedRequest(ctx, session, http.MethodGet, "/api/v1/usage/stats?"+q.Encode(), nil)
			if err != nil {
				if unsupportedStatus(statusCode(err, response)) {
					break
				}
				return stats, err
			}
			object := decodeMap(raw)
			if all, ok := explicitPeriods(object); ok {
				periods = all
				found = true
				break
			}
			periods[i] = parsePeriod(object)
			found = true
		}
		stats.Last24Hours, stats.Last7Days, stats.Last30Days = periods[0], periods[1], periods[2]
	}
	// 无时间分桶时读取日志；不使用总成功率填满 48 个不存在的采样点。
	if !timed && !explicitHealth {
		rows, supported, err := p.usageRows(ctx, session, "/api/v1/usage", now.Add(-30*24*time.Hour), now)
		if err != nil {
			return stats, err
		}
		if supported {
			var periods [3]provider.UsagePeriod
			for _, row := range rows {
				addUsageRow(row, now, &periods, successCounts, true, false)
			}
			stats.Last24Hours, stats.Last7Days, stats.Last30Days = periods[0], periods[1], periods[2]
			found = true
		}
	}
	rows, errorsSupported, err := p.usageRows(ctx, session, "/api/v1/usage/errors", now.Add(-24*time.Hour), now)
	if err != nil {
		if isChallengeError(err) || statusCode(err, nil) == http.StatusUnauthorized {
			return stats, err
		}
		// Sites may disable the error-requests view (HTTP 403); keep already collected usage stats.
		errorsSupported = false
	}
	if errorsSupported {
		var periods [3]provider.UsagePeriod
		for _, row := range rows {
			addUsageRow(row, now, &periods, errorCounts, true, true)
		}
		stats.Last24Hours.Errors = periods[0].Errors
	}
	if !found {
		return stats, errors.New("Sub2API usage statistics are unavailable")
	}
	if !explicitHealth {
		for i, successes := range successCounts {
			if total := successes + errorCounts[i]; total > 0 {
				stats.Health24Hours[i] = successes * 100 / total
			}
		}
	}
	healthEnd := now.Unix()
	healthStart := healthEnd - 48*1800
	health := &provider.AccountHealth{
		Start:    healthStart,
		End:      healthEnd,
		Buckets:  make([]provider.HealthBucket, 48),
		Complete: timed || errorsSupported,
		SyncedAt: now,
	}
	for i := 0; i < 48; i++ {
		health.Buckets[i] = provider.HealthBucket{
			Start:   healthStart + int64(i)*1800,
			Success: successCounts[i],
			Failed:  errorCounts[i],
		}
		health.Success += successCounts[i]
		health.Failed += errorCounts[i]
	}
	if !health.Complete {
		health.Error = "unsupported_site"
	}
	stats.Health = health
	return stats, nil
}

func parsePeriod(value any) provider.UsagePeriod {
	object, _ := value.(map[string]any)
	tokens := lookupShallow(object, "tokens", "total_tokens", "token_count")
	if tokens == nil {
		tokens = valueInt64(object["input_tokens"]) + valueInt64(object["output_tokens"])
	}
	return provider.UsagePeriod{Requests: valueInt64(lookupShallow(object, "requests", "request_count", "total_requests", "count")), Tokens: valueInt64(tokens), Quota: moneyUnits(lookupShallow(object, "actual_cost", "total_actual_cost", "cost", "quota")), Errors: valueInt64(lookupShallow(object, "errors", "error_count", "failed_requests"))}
}
func explicitPeriods(object map[string]any) ([3]provider.UsagePeriod, bool) {
	var result [3]provider.UsagePeriod
	found := false
	for i, keys := range [][]string{{"last_24_hours", "24h"}, {"last_7_days", "7d"}, {"last_30_days", "30d"}} {
		if value := lookupShallow(object, keys...); value != nil {
			result[i] = parsePeriod(value)
			found = true
		}
	}
	return result, found
}
func rowTime(row any) time.Time {
	value := lookup(row, "created_at", "timestamp", "time", "date", "hour")
	text := valueString(value)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:00", "2006-01-02 15:00", "2006-01-02"} {
		if parsed, err := time.Parse(layout, text); err == nil {
			return parsed
		}
	}
	if unix := valueInt64(value); unix > 0 {
		if unix > 1e12 {
			unix /= 1000
		}
		return time.Unix(unix, 0)
	}
	return time.Time{}
}
func addUsageRow(row any, now time.Time, periods *[3]provider.UsagePeriod, buckets []int64, single, failed bool) {
	at := rowTime(row)
	age := now.Sub(at)
	if at.IsZero() || age < 0 || age >= 30*24*time.Hour {
		return
	}
	period := parsePeriod(row)
	if single {
		period.Requests = 1
	}
	if failed {
		period.Errors, period.Requests, period.Tokens, period.Quota = period.Requests, 0, 0, 0
	}
	for i, duration := range []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour} {
		if age < duration {
			periods[i].Requests += period.Requests
			periods[i].Tokens += period.Tokens
			periods[i].Quota += period.Quota
			periods[i].Errors += period.Errors
		}
	}
	if age < 24*time.Hour {
		index := 47 - int(age/(30*time.Minute))
		if failed {
			buckets[index] += period.Errors
		} else {
			buckets[index] += period.Requests
		}
	}
}
func (p *Provider) usageRows(ctx context.Context, session provider.Session, path string, start, end time.Time) ([]any, bool, error) {
	rows := []any{}
	for page := 1; page <= 50; page++ {
		q := url.Values{"page": {fmt.Sprint(page)}, "page_size": {"100"}, "start_date": {start.Format("2006-01-02")}, "end_date": {end.Format("2006-01-02")}, "start_time": {start.Format(time.RFC3339)}, "end_time": {end.Format(time.RFC3339)}, "timezone": {"UTC"}}
		raw, response, err := p.authorizedRequest(ctx, session, http.MethodGet, path+"?"+q.Encode(), nil)
		if err != nil {
			if unsupportedStatus(statusCode(err, response)) {
				return nil, false, nil
			}
			return nil, false, err
		}
		object := decodeMap(raw)
		items, ok := lookupShallow(object, "items", "list", "records", "errors").([]any)
		if !ok {
			return nil, false, errors.New("invalid Sub2API usage list")
		}
		rows = append(rows, items...)
		total := valueInt64(object["total"])
		if len(items) == 0 || total > 0 && int64(len(rows)) >= total || total == 0 && len(items) < 100 {
			return rows, true, nil
		}
	}
	return nil, false, errors.New("Sub2API usage response exceeds pagination limit")
}

func (p *Provider) GetModels(ctx context.Context, session provider.Session) ([]string, error) {
	if err := p.ensureSession(ctx, session); err != nil {
		return nil, err
	}
	anySupported := false
	for _, path := range []string{"/api/v1/usage/dashboard/models", "/api/v1/groups/available", "/api/v1/channels/available"} {
		raw, response, err := p.authorizedRequest(ctx, session, http.MethodGet, path, nil)
		if err != nil {
			if unsupportedStatus(statusCode(err, response)) {
				continue
			}
			return nil, err
		}
		anySupported = true
		models := extractModels(raw, strings.HasSuffix(path, "/models"))
		if len(models) > 0 {
			return models, nil
		}
	}
	if !anySupported {
		return nil, errors.New("Sub2API models endpoints are unavailable")
	}
	return []string{}, nil
}
func extractModels(raw json.RawMessage, modelContext bool) []string {
	var root any
	if json.Unmarshal(raw, &root) != nil {
		return nil
	}
	seen := map[string]bool{}
	var walk func(any, bool)
	walk = func(value any, models bool) {
		switch item := value.(type) {
		case []any:
			for _, child := range item {
				walk(child, models)
			}
		case map[string]any:
			if models {
				walk(lookupShallow(item, "model", "model_name", "name", "id"), true)
			}
			for key, child := range item {
				switch key {
				case "models", "allowed_models", "supported_models", "available_models":
					walk(child, true)
				case "groups", "channels", "items", "data":
					walk(child, models)
				}
			}
		case string:
			if models && strings.TrimSpace(item) != "" && len(item) <= 200 {
				seen[item] = true
			}
		}
	}
	walk(root, modelContext)
	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
