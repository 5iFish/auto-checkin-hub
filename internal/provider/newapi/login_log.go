package newapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

// AgentRouter leaves setting empty and records the daily login credit as a
// type-4 system event. Login timestamps and unrelated top-ups are insufficient.
func needsDailyLog(session provider.Session, user wireUser) bool {
	return user.Setting.AllowanceDate == "" && usesOAuthCookie(session)
}

var dailyCredit = regexp.MustCompile(`^每日签到成功[，,！!：:。 ]+增加额度[：: ]+[\s\p{Sc}\p{So}\x{FE0F}]*([0-9]+(?:\.[0-9]+)?)\s*额度$`)

func (p *Provider) dailyCheckInLog(ctx context.Context, session provider.Session, user wireUser, now time.Time) (time.Time, string, error) {
	local := now.In(accountLocation(session.Account))
	start := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, local.Location())
	path := fmt.Sprintf("/api/log/self?p=1&page_size=20&type=4&start_timestamp=%d&end_timestamp=%d", start.Unix(), now.Unix())
	data, _, err := p.authorizedRequest(ctx, session, http.MethodGet, path, strconv.FormatInt(user.ID, 10), nil)
	if err != nil {
		return time.Time{}, "", err
	}
	var page struct {
		Total *int `json:"total"`
		Items []struct {
			ID        int64  `json:"id"`
			UserID    int64  `json:"user_id"`
			Username  string `json:"username"`
			Type      int    `json:"type"`
			CreatedAt int64  `json:"created_at"`
			Content   string `json:"content"`
		} `json:"items"`
	}
	if json.Unmarshal(data, &page) != nil || page.Items == nil || len(page.Items) > 20 {
		return time.Time{}, "", errors.New("invalid NewAPI daily check-in log")
	}
	for _, entry := range page.Items {
		ts := entry.CreatedAt
		if ts > 1e12 {
			ts /= 1000
		}
		if entry.ID <= 0 || entry.Type != 4 || entry.UserID != user.ID || entry.Username != user.Username || ts < start.Unix() || ts > now.Unix() {
			continue
		}
		match := dailyCredit.FindStringSubmatch(strings.TrimSpace(entry.Content))
		if match != nil && strings.ContainsAny(match[1], "123456789") {
			return time.Unix(ts, 0), formatCreditAmount(match[1]), nil
		}
	}
	// A missing record on a partial page is not permission to repeat login.
	if page.Total == nil || *page.Total != len(page.Items) {
		return time.Time{}, "", errors.New("incomplete NewAPI daily check-in log")
	}
	return time.Time{}, "", nil
}

func formatCreditAmount(raw string) string {
	val, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		return ""
	}
	rounded := math.Round(val*100) / 100
	if math.Abs(val-rounded) < 1e-6 {
		return fmt.Sprintf("$%.2f", rounded)
	}
	return "$" + strconv.FormatFloat(val, 'f', -1, 64)
}
