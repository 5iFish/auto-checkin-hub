package sub2api

import (
	"bytes"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
)

func decodeMap(raw []byte) map[string]any {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return map[string]any{}
	}
	if object, ok := value.(map[string]any); ok {
		return object
	}
	return map[string]any{"items": value}
}

// 别名按显式优先级匹配，避免 map 迭代顺序导致 balance/quota 等字段随机变化。
func lookupShallow(object map[string]any, keys ...string) any {
	for _, key := range keys {
		if value := object[key]; value != nil {
			return value
		}
	}
	return nil
}
func lookup(value any, names ...string) any {
	switch object := value.(type) {
	case map[string]any:
		if found := lookupShallow(object, names...); found != nil {
			return found
		}
		keys := make([]string, 0, len(object))
		for key := range object {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if found := lookup(object[key], names...); found != nil {
				return found
			}
		}
	case []any:
		for _, child := range object {
			if found := lookup(child, names...); found != nil {
				return found
			}
		}
	}
	return nil
}
func valueString(value any) string {
	switch item := value.(type) {
	case string:
		return strings.TrimSpace(item)
	case json.Number:
		return item.String()
	case float64:
		return strconv.FormatFloat(item, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(item, 10)
	case int:
		return strconv.Itoa(item)
	case bool:
		return strconv.FormatBool(item)
	default:
		return ""
	}
}
func valueInt64(value any) int64 {
	if n, err := strconv.ParseInt(valueString(value), 10, 64); err == nil {
		return n
	}
	return int64(valueFloat(value))
}
func valueFloat(value any) float64 {
	n, err := strconv.ParseFloat(valueString(value), 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	return n
}
func valueBool(value any) bool {
	switch strings.ToLower(valueString(value)) {
	case "1", "true", "yes", "enabled", "on":
		return true
	}
	return false
}
func formatBalance(value any) string {
	raw := valueString(value)
	amount, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(amount) || math.IsInf(amount, 0) {
		return ""
	}
	return strconv.FormatFloat(amount, 'f', 2, 64)
}

// Public quota uses micro-dollar units; metadata retains full precision for calculations.
func moneyUnits(value any) int64 { return int64(math.Round(valueFloat(value) * 1_000_000)) }
func moneyString(units int64) string {
	return strconv.FormatFloat(float64(units)/1_000_000, 'f', -1, 64)
}
func moneyDisplayString(units int64) string {
	return strconv.FormatFloat(float64(units)/1_000_000, 'f', 2, 64)
}
