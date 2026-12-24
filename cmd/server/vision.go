package main

import (
	"context"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/solver"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

type storeVision struct {
	store   *storage.Store
	options llm.Options
}

func (v storeVision) Decide(ctx context.Context, request llm.DecisionRequest) (llm.Decision, string, error) {
	client, err := solver.VisionFromStore(ctx, v.store, v.options)
	if err != nil {
		return llm.Decision{}, "", err
	}
	return client.Decide(ctx, request)
}
