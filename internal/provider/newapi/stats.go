package newapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

const usagePageSize = 100

// usageLogPage is the minimal subset of /api/log/self needed for aggregation.
// Raw request details, token names, and IP addresses are deliberately ignored.
type usageLogPage struct {
	Items []struct {
		ModelName        string `json:"model_name"`
		PromptTokens     int64  `json:"prompt_tokens"`
		CompletionTokens int64  `json:"completion_tokens"`
		Quota            int64  `json:"quota"`
		CreatedAt        int64  `json:"created_at"`
		UseTime          int64  `json:"use_time"`
		Other            string `json:"other"`
	} `json:"items"`
	Total int64 `json:"total"`
}

func (p *Provider) QuotaPerUnit(ctx context.Context, base string) int64 {
	return p.fetchQuotaPerUnit(ctx, base)
}

func (p *Provider) fetchQuotaPerUnit(ctx context.Context, base string) int64 {
	data, _, err := p.client.request(ctx, base, http.MethodGet, "/api/status", "", "", nil, "", nil)
	if err != nil {
		return p.cachedQuotaPerUnit(base)
	}
	var status struct {
		QuotaPerUnit int64 `json:"quota_per_unit"`
	}
	if json.Unmarshal(data, &status) != nil || status.QuotaPerUnit <= 0 {
		return p.cachedQuotaPerUnit(base)
	}
	p.rememberQuotaPerUnit(base, status.QuotaPerUnit)
	return status.QuotaPerUnit
}

func parseCacheTokens(other string) int64 {
	if other == "" {
		return 0
	}
	var extra struct {
		CacheTokens     int64 `json:"cache_tokens"`
		CachedTokens    int64 `json:"cached_tokens"`
		CacheReadTokens int64 `json:"cache_read_tokens"`
	}
	if json.Unmarshal([]byte(other), &extra) != nil {
		return 0
	}
	if extra.CacheTokens > 0 {
		return extra.CacheTokens
	}
	if extra.CachedTokens > 0 {
		return extra.CachedTokens
	}
	if extra.CacheReadTokens > 0 {
		return extra.CacheReadTokens
	}
	return 0
}

func (p *Provider) GetUsageSummary(ctx context.Context, session provider.Session, query provider.UsageWindowQuery) (provider.SiteUsageSummary, error) {
	ctx = withCredentials(ctx, session.Credentials)
	userID, err := p.identity(ctx, session)
	if err != nil {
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

	perUnit := p.fetchQuotaPerUnit(ctx, session.Account.BaseURL)
	models := map[string]*provider.ModelUsage{}
	buckets := map[int64]map[string]int64{}
	var totals provider.UsageTotals
	fetched := int64(0)
	truncated := false

	for pageNum := 1; ; pageNum++ {
		path := fmt.Sprintf("/api/log/self?p=%d&page_size=%d&type=2&start_timestamp=%d&end_timestamp=%d", pageNum, usagePageSize, query.Start, query.End)
		raw, _, err := p.authorizedRequest(ctx, session, http.MethodGet, path, userID, nil)
		if err != nil {
			return provider.SiteUsageSummary{}, err
		}
		var page usageLogPage
		if json.Unmarshal(raw, &page) != nil || page.Items == nil || len(page.Items) > usagePageSize {
			return provider.SiteUsageSummary{}, errors.New("invalid NewAPI usage log response")
		}
		for _, it := range page.Items {
			ts := it.CreatedAt
			if ts > 1e12 {
				ts /= 1000
			}
			if ts > 0 && query.Start > 0 && query.End > 0 && (ts < query.Start || ts > query.End) {
				continue
			}
			model := it.ModelName
			if model == "" {
				model = "未知模型"
			}
			m := models[model]
			if m == nil {
				m = &provider.ModelUsage{Model: model}
				models[model] = m
			}
			m.Calls++
			m.PromptTokens += it.PromptTokens
			m.CompletionTokens += it.CompletionTokens
			m.Quota += it.Quota
			m.UseSeconds += it.UseTime
			totals.Calls++
			totals.PromptTokens += it.PromptTokens
			totals.CompletionTokens += it.CompletionTokens
			totals.Quota += it.Quota
			if cacheTokens := parseCacheTokens(it.Other); cacheTokens > 0 {
				m.CacheTokens += cacheTokens
				totals.CacheTokens += cacheTokens
			}
			if ts > 0 {
				b := provider.AlignBucket(ts, bucketSeconds, query.BucketOffset)
				bm := buckets[b]
				if bm == nil {
					bm = map[string]int64{}
					buckets[b] = bm
				}
				bm[model] += it.PromptTokens + it.CompletionTokens
			}
		}
		fetched += int64(len(page.Items))
		if len(page.Items) == 0 {
			break
		}
		if page.Total > 0 && fetched >= page.Total {
			break
		}
		if pageNum >= maxPages {
			truncated = page.Total == 0 || fetched < page.Total
			break
		}
		if len(page.Items) < usagePageSize {
			break
		}
	}

	totals.TotalTokens = totals.PromptTokens + totals.CompletionTokens
	if perUnit > 0 {
		totals.CostUSD = float64(totals.Quota) / float64(perUnit)
	}
	out := provider.SiteUsageSummary{
		Totals:    totals,
		PerUnit:   perUnit,
		CostKnown: perUnit > 0,
		Truncated: truncated,
		Models:    make([]provider.ModelUsage, 0, len(models)),
		Series:    make([]provider.UsageSeriesBucket, 0, len(buckets)),
	}
	for _, m := range models {
		m.TotalTokens = m.PromptTokens + m.CompletionTokens
		if perUnit > 0 {
			m.CostUSD = float64(m.Quota) / float64(perUnit)
		}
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
	for startAt, bm := range buckets {
		tokens := make([]provider.UsageModelTokens, 0, len(bm))
		for model, n := range bm {
			if n > 0 {
				tokens = append(tokens, provider.UsageModelTokens{Model: model, Tokens: n})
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
