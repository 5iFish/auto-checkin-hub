package provider

import (
	"context"
	"errors"
	"sync"
)

var ErrProviderNotFound = errors.New("provider not found")

type Registry struct {
	mu        sync.RWMutex
	providers map[SiteType]SiteProvider
}

func NewRegistry(providers ...SiteProvider) *Registry {
	r := &Registry{providers: make(map[SiteType]SiteProvider)}
	for _, p := range providers {
		if p != nil {
			r.providers[p.Type()] = p
		}
	}
	return r
}

func (r *Registry) Register(p SiteProvider) error {
	if p == nil {
		return errors.New("provider is nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.providers == nil {
		r.providers = make(map[SiteType]SiteProvider)
	}
	r.providers[p.Type()] = p
	return nil
}

func (r *Registry) Get(site SiteType) (SiteProvider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p := r.providers[site]
	if p == nil {
		return nil, ErrProviderNotFound
	}
	return p, nil
}

func (r *Registry) All() []SiteProvider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]SiteProvider, 0, len(r.providers))
	for _, p := range r.providers {
		out = append(out, p)
	}
	return out
}

type Prober interface {
	Probe(ctx context.Context, baseURL string) (SiteCapabilities, error)
}
type Refresher interface {
	Refresh(ctx context.Context, session Session) (Credentials, error)
}
type ModelProvider interface {
	GetModels(ctx context.Context, session Session) ([]string, error)
}
type UsageStatsProvider interface {
	GetUsageStats(ctx context.Context, session Session) (UsageStats, error)
}
type UsageSummaryProvider interface {
	GetUsageSummary(ctx context.Context, session Session, query UsageWindowQuery) (SiteUsageSummary, error)
}
