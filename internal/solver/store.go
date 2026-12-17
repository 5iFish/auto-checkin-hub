package solver

import (
	"context"
	"errors"

	"github.com/5iFish/auto-checkin-hub/internal/llm"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

// VisionFromStore 只从 Vault 读取优先级最高的启用模型；列表 API 默认仍是脱敏的。
func VisionFromStore(ctx context.Context, store *storage.Store, options llm.Options) (*llm.Client, error) {
	if store == nil {
		return nil, errors.New("模型存储不能为空")
	}
	records, err := store.ListEnabledLLMProviders(ctx)
	if err != nil {
		return nil, err
	}
	providers := make([]llm.Provider, 0, len(records))
	for _, record := range records {
		endpoint, _ := record.Config["base_url"].(string)
		model, _ := record.Config["model"].(string)
		providers = append(providers, llm.Provider{Name: record.Name, BaseURL: endpoint, Model: model, APIKey: record.APIKey, Priority: record.Priority, Enabled: record.Enabled})
	}
	return llm.NewClient(providers, options)
}
