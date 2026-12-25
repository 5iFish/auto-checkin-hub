package account

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/config"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

var ErrInvalidWindow = errors.New("window must be 24h, 7d, or 30d")

type usageTrendKey struct {
	model     string
	aggregate bool
}

type windowSpec struct {
	duration      time.Duration
	bucketSeconds int64
	maxPages      int
}

func resolveWindow(window string) (windowSpec, bool) {
	switch window {
	case "24h":
		return windowSpec{duration: 24 * time.Hour, bucketSeconds: 3600, maxPages: 20}, true
	case "7d":
		return windowSpec{duration: 7 * 24 * time.Hour, bucketSeconds: 86400, maxPages: 60}, true
	case "30d":
		return windowSpec{duration: 30 * 24 * time.Hour, bucketSeconds: 86400, maxPages: 100}, true
	default:
		return windowSpec{}, false
	}
}

func (s *Service) scheduleLocation(ctx context.Context) (*time.Location, string) {
	s.mu.RLock()
	tz := s.defaultSchedule.Timezone
	s.mu.RUnlock()
	if s.store != nil {
		var saved config.ScheduleConfig
		if ok, err := s.store.GetSetting(ctx, "schedule", &saved); err == nil && ok && strings.TrimSpace(saved.Timezone) != "" {
			tz = saved.Timezone
		}
	}
	if strings.TrimSpace(tz) != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			return loc, tz
		}
	}
	return time.Local, time.Local.String()
}

// UsageSummary returns the cross-account usage aggregation for window ("24h", "7d", or "30d").
// When forceRefresh is false it reads from the SQLite cache first, falling back to live collection
// on a cache miss. Per-account failures are isolated and reported honestly without fabricating data.
func (s *Service) UsageSummary(ctx context.Context, window string, forceRefresh bool) (provider.UsageSummary, error) {
	spec, ok := resolveWindow(window)
	if !ok {
		return provider.UsageSummary{}, ErrInvalidWindow
	}
	if !forceRefresh {
		var cached provider.UsageSummary
		if _, hit, err := s.store.GetUsageSummaryCache(ctx, window, &cached); err != nil {
			return provider.UsageSummary{}, err
		} else if hit {
			cached.FromCache = true
			if cached.Accounts == nil {
				cached.Accounts = []provider.UsageSummaryAccount{}
			}
			if cached.Models == nil {
				cached.Models = []provider.UsageSummaryModel{}
			}
			if cached.Series == nil {
				cached.Series = []provider.UsageSeriesBucket{}
			}
			if accounts, err := s.store.ListAccounts(ctx); err == nil {
				names := make(map[int64]string, len(accounts))
				for _, a := range accounts {
					names[a.ID] = a.Name
				}
				for i := range cached.Accounts {
					if liveName, exists := names[cached.Accounts[i].AccountID]; exists && liveName != "" {
						cached.Accounts[i].Name = liveName
					}
				}
			}
			return cached, nil
		}
	}

	now := time.Now().UTC()
	loc, tzName := s.scheduleLocation(ctx)
	_, offset := now.In(loc).Zone()
	end := now.Unix()
	start := end - int64(spec.duration/time.Second)
	minutes := spec.duration.Minutes()
	query := provider.UsageWindowQuery{
		Window:        window,
		Start:         start,
		End:           end,
		BucketSeconds: spec.bucketSeconds,
		BucketOffset:  int64(offset),
		Timezone:      tzName,
		MaxPages:      spec.maxPages,
	}

	accounts, err := s.store.ListAccounts(ctx)
	if err != nil {
		return provider.UsageSummary{}, err
	}

	out := provider.UsageSummary{
		Window:        window,
		Start:         start,
		End:           end,
		BucketSeconds: spec.bucketSeconds,
		SyncedAt:      now,
		FromCache:     false,
		AccountCount:  len(accounts),
		Accounts:      make([]provider.UsageSummaryAccount, 0, len(accounts)),
		Models:        []provider.UsageSummaryModel{},
		Series:        []provider.UsageSeriesBucket{},
		Failed:        []provider.UsageAccountFailure{},
	}

	modelAgg := map[string]*provider.UsageSummaryModel{}
	bucketAgg := map[int64]map[usageTrendKey]int64{}

	type accountResult struct {
		acc     storage.Account
		summary provider.SiteUsageSummary
		err     error
	}
	results := make([]accountResult, len(accounts))
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for i, acc := range accounts {
		wg.Add(1)
		go func(idx int, account storage.Account) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			siteSummary, collectErr := s.collectAccountUsageSummary(ctx, account, query)
			results[idx] = accountResult{acc: account, summary: siteSummary, err: collectErr}
		}(i, acc)
	}
	wg.Wait()

	for _, res := range results {
		acc := res.acc
		if res.err != nil {
			out.Failed = append(out.Failed, provider.UsageAccountFailure{
				AccountID: acc.ID,
				Name:      acc.Name,
				SiteType:  provider.SiteType(acc.SiteType),
				Error:     safeUsageError(res.err),
			})
			continue
		}
		siteSummary := res.summary
		out.SucceededCount++
		if siteSummary.Truncated {
			out.Truncated = true
		}
		if !siteSummary.CostKnown {
			out.PartialCost = true
		}

		accItem := provider.UsageSummaryAccount{
			AccountID:        acc.ID,
			Name:             acc.Name,
			SiteType:         provider.SiteType(acc.SiteType),
			BaseURL:          acc.BaseURL,
			Calls:            siteSummary.Totals.Calls,
			PromptTokens:     siteSummary.Totals.PromptTokens,
			CompletionTokens: siteSummary.Totals.CompletionTokens,
			TotalTokens:      siteSummary.Totals.TotalTokens,
			CacheTokens:      siteSummary.Totals.CacheTokens,
			Quota:            siteSummary.Totals.Quota,
			PerUnit:          siteSummary.PerUnit,
			CostKnown:        siteSummary.CostKnown,
			CostUSD:          siteSummary.Totals.CostUSD,
			CacheRate:        calcCacheRate(siteSummary.Totals.CacheTokens, siteSummary.Totals.PromptTokens),
			AvgRPM:           float64(siteSummary.Totals.Calls) / minutes,
			AvgTPM:           float64(siteSummary.Totals.TotalTokens) / minutes,
		}
		out.Accounts = append(out.Accounts, accItem)

		out.Totals.Calls += accItem.Calls
		out.Totals.PromptTokens += accItem.PromptTokens
		out.Totals.CompletionTokens += accItem.CompletionTokens
		out.Totals.TotalTokens += accItem.TotalTokens
		out.Totals.CacheTokens += accItem.CacheTokens
		out.Totals.Quota += accItem.Quota
		if accItem.CostKnown {
			out.Totals.CostUSD += accItem.CostUSD
		}

		for _, m := range siteSummary.Models {
			g := modelAgg[m.Model]
			if g == nil {
				g = &provider.UsageSummaryModel{Model: m.Model}
				modelAgg[m.Model] = g
			}
			g.Calls += m.Calls
			g.PromptTokens += m.PromptTokens
			g.CompletionTokens += m.CompletionTokens
			g.TotalTokens += m.TotalTokens
			g.CacheTokens += m.CacheTokens
			g.Quota += m.Quota
			if siteSummary.CostKnown {
				g.CostUSD += m.CostUSD
			}
		}

		for _, b := range siteSummary.Series {
			bm := bucketAgg[b.Start]
			if bm == nil {
				bm = map[usageTrendKey]int64{}
				bucketAgg[b.Start] = bm
			}
			for _, tok := range b.Tokens {
				if tok.Tokens > 0 {
					bm[usageTrendKey{model: tok.Model, aggregate: tok.Aggregate}] += tok.Tokens
				}
			}
		}
	}

	out.FailedCount = len(out.Failed)
	out.Partial = out.FailedCount > 0 || out.Truncated
	out.CacheRate = calcCacheRate(out.Totals.CacheTokens, out.Totals.PromptTokens)
	out.AvgRPM = float64(out.Totals.Calls) / minutes
	out.AvgTPM = float64(out.Totals.TotalTokens) / minutes

	out.Models = make([]provider.UsageSummaryModel, 0, len(modelAgg))
	for _, g := range modelAgg {
		g.CacheRate = calcCacheRate(g.CacheTokens, g.PromptTokens)
		g.AvgRPM = float64(g.Calls) / minutes
		g.AvgTPM = float64(g.TotalTokens) / minutes
		out.Models = append(out.Models, *g)
	}
	sort.Slice(out.Models, func(i, j int) bool {
		a, b := out.Models[i], out.Models[j]
		if a.TotalTokens != b.TotalTokens {
			return a.TotalTokens > b.TotalTokens
		}
		if a.Calls != b.Calls {
			return a.Calls > b.Calls
		}
		return a.Model < b.Model
	})
	sort.Slice(out.Accounts, func(i, j int) bool {
		a, b := out.Accounts[i], out.Accounts[j]
		if a.TotalTokens != b.TotalTokens {
			return a.TotalTokens > b.TotalTokens
		}
		if a.Calls != b.Calls {
			return a.Calls > b.Calls
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.AccountID < b.AccountID
	})

	if len(bucketAgg) > 0 || out.Totals.TotalTokens > 0 {
		firstBucket := provider.AlignBucket(start, spec.bucketSeconds, int64(offset))
		lastBucket := provider.AlignBucket(end, spec.bucketSeconds, int64(offset))
		for ts := range bucketAgg {
			if ts < firstBucket {
				firstBucket = ts
			}
			if ts > lastBucket {
				lastBucket = ts
			}
		}
		// Guard against corrupted timestamps producing unbounded bucket arrays.
		maxBuckets := int64(64)
		if (lastBucket-firstBucket)/spec.bucketSeconds > maxBuckets {
			firstBucket = provider.AlignBucket(start, spec.bucketSeconds, int64(offset))
			lastBucket = provider.AlignBucket(end, spec.bucketSeconds, int64(offset))
		}
		for bucketStart := firstBucket; bucketStart <= lastBucket; bucketStart += spec.bucketSeconds {
			bm := bucketAgg[bucketStart]
			tokens := make([]provider.UsageModelTokens, 0, len(bm))
			for key, n := range bm {
				if n > 0 {
					tokens = append(tokens, provider.UsageModelTokens{Model: key.model, Tokens: n, Aggregate: key.aggregate})
				}
			}
			sort.Slice(tokens, func(i, j int) bool {
				if tokens[i].Tokens != tokens[j].Tokens {
					return tokens[i].Tokens > tokens[j].Tokens
				}
				if tokens[i].Model != tokens[j].Model {
					return tokens[i].Model < tokens[j].Model
				}
				return !tokens[i].Aggregate && tokens[j].Aggregate
			})
			out.Series = append(out.Series, provider.UsageSeriesBucket{Start: bucketStart, Tokens: tokens})
		}
	}

	if err := s.store.SaveUsageSummaryCache(ctx, window, out, out.SyncedAt); err != nil {
		return provider.UsageSummary{}, err
	}
	return out, nil
}

func (s *Service) collectAccountUsageSummary(ctx context.Context, acc storage.Account, query provider.UsageWindowQuery) (result provider.SiteUsageSummary, resultErr error) {
	accountCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	// Every upstream usage request MUST go through the account-bound proxy when configured.
	proxy, bound, err := s.store.AccountProxy(accountCtx, acc.ID)
	if err != nil {
		return provider.SiteUsageSummary{}, err
	}
	if bound {
		transport, err := provider.NewProxyTransport(provider.ProxyConfig{URL: proxy.URL, Username: proxy.Username, Password: proxy.Password})
		if err != nil {
			return provider.SiteUsageSummary{}, err
		}
		defer transport.CloseIdleConnections()
		accountCtx = provider.ContextWithProxyTransport(accountCtx, transport)
	}

	p, err := s.registry.Get(provider.SiteType(acc.SiteType))
	if err != nil {
		return provider.SiteUsageSummary{}, err
	}
	summaryProvider, ok := p.(provider.UsageSummaryProvider)
	if !ok {
		return provider.SiteUsageSummary{}, errors.New("provider does not support usage summary")
	}

	snapshot, err := storage.LoadCredentialSnapshot(accountCtx, s.store, acc.ID)
	if err != nil {
		return provider.SiteUsageSummary{}, err
	}
	credentials := provider.Credentials(snapshot.Values)
	defer func() {
		if flushErr := snapshot.Flush(accountCtx); flushErr != nil && resultErr == nil {
			result = provider.SiteUsageSummary{}
			resultErr = fmt.Errorf("persist refreshed credentials: %w", flushErr)
		}
	}()

	session := provider.Session{
		Account: provider.SiteAccount{
			ID:          acc.ID,
			Name:        acc.Name,
			SiteType:    provider.SiteType(acc.SiteType),
			BaseURL:     acc.BaseURL,
			Timezone:    acc.Timezone,
			AuthMode:    acc.AuthMode,
			CheckInMode: acc.CheckInMode,
			Config:      acc.Config,
		},
		Credentials:     credentials,
		Runtime:         &snapshot.Runtime,
		BrowserBaseline: &provider.BrowserActionBaseline{},
	}
	if refresher, ok := p.(provider.Refresher); ok && len(credentials["refresh_cookie"]) > 0 && len(credentials["access_token"]) == 0 {
		updated, refreshErr := refresher.Refresh(accountCtx, session)
		if refreshErr != nil {
			return provider.SiteUsageSummary{}, refreshErr
		}
		for name, value := range updated {
			if storage.IsSecretKey(name) {
				credentials[name] = append([]byte(nil), value...)
			}
		}
	}

	return summaryProvider.GetUsageSummary(accountCtx, session, query)
}

func calcCacheRate(cacheTokens, promptTokens int64) *float64 {
	if promptTokens <= 0 {
		return nil
	}
	rate := float64(cacheTokens) / float64(promptTokens)
	if rate < 0 {
		rate = 0
	}
	if rate > 1 {
		rate = 1
	}
	return &rate
}

func safeUsageError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "request timed out"
	}
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return msg
}
