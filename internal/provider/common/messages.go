package common

import "strings"

// ContainsAny reports whether text contains any of the provided substrings.
func ContainsAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

// HasCheckInRejection reports whether a message expresses an explicit check-in
// refusal, error, or disabled state.
func HasCheckInRejection(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	return ContainsAny(lower,
		"failed", "fail", "error", "denied", "rejected", "disabled", "expired", "revoked",
		"unauthorized", "forbidden", "invalid", "not enabled",
		"失败", "错误", "拒绝", "未开启", "关闭", "无效", "无法", "异常", "未满足", "不足", "请先",
	)
}

// IsInstructionalCheckInMessage reports whether text looks like rule/help copy
// (e.g., "领取成功后...", "If you already claimed today...") rather than a
// concrete check-in result.
func IsInstructionalCheckInMessage(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	return ContainsAny(lower,
		"领取成功后", "签到成功后", "打卡成功后", "成功后可",
		"满足条件", "条件满足", "即可签到",
		"签到规则", "领取规则", "领取说明", "活动说明",
		"不可重复签到", "禁止重复签到", "请勿重复签到",
		"如果", "若本轮", "若您", "如需",
		"if you", "if the", "when you", "after a successful", "after you claim",
		"check-in rules", "claim rules",
	)
}

// HasExplicitCurrentCheckInState reports whether text directly states the
// account's current checked-in/claimed state without conditional phrasing.
func HasExplicitCurrentCheckInState(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	if ContainsAny(lower,
		"如果", "若本轮", "若您", "如需",
		"if you", "if the", "when you", "after a successful", "after you claim",
	) {
		return false
	}
	return ContainsAny(lower,
		"already checked in", "checked in today",
		"already claimed", "already claimed today",
		"今日已领取", "本轮已领取",
		"今日已签到", "今天已签到", "今天已经签到",
		"本轮已签到", "本轮已完成签到", "本周期已签到",
	)
}

// HasCheckInFailureMessage reports whether text indicates check-in failure,
// negation ("not checked in"), or rule-only copy without current state.
func HasCheckInFailureMessage(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	if IsInstructionalCheckInMessage(lower) && !HasExplicitCurrentCheckInState(lower) {
		return true
	}
	if ContainsAny(lower,
		"if ", "when ", "after a successful", "after you claim",
		"check-in rules", "claim rules",
		"not claimed", "not yet claimed", "未领取", "尚未领取", "还未领取", "未能领取",
		"not checked in", "haven't checked in", "have not checked in", "not yet checked in",
		"not signed in", "未签到", "尚未签到", "还未签到", "未完成签到", "未能签到",
	) {
		return true
	}
	return HasCheckInRejection(lower)
}

// IsAlreadyCheckedInMessage reports whether text affirmatively indicates the
// account has already checked in / claimed for the current cycle.
func IsAlreadyCheckedInMessage(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" || HasCheckInFailureMessage(lower) || (IsInstructionalCheckInMessage(lower) && !HasExplicitCurrentCheckInState(lower)) {
		return false
	}
	if ContainsAny(lower,
		"not checked in", "haven't checked in", "have not checked in", "not yet checked in",
		"not signed in", "尚未签到", "还未签到", "未签到", "未完成签到", "未能签到", "签到失败",
		"expired", "revoked", "unauthorized", "forbidden", "invalid", "turnstile", "captcha",
		"已失效", "已过期",
	) {
		return false
	}
	return ContainsAny(lower,
		"already claimed", "already claimed today", "今日已领取", "本轮已领取",
		"already checked in",
		"checked in today",
		"今日已签到",
		"今天已签到",
		"今天已经签到",
		"本轮已签到",
		"本轮已完成签到",
		"本周期已签到",
		"请勿重复签到",
	)
}

// HasCheckInSuccessMessage reports whether text affirmatively indicates a fresh
// check-in succeeded without negation, failure, or instructional wording.
func HasCheckInSuccessMessage(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" || HasCheckInFailureMessage(lower) || IsInstructionalCheckInMessage(lower) {
		return false
	}
	return ContainsAny(lower,
		"签到成功", "打卡成功", "领取成功", "奖励已发放", "签到奖励已到账",
		"check-in succeeded", "check-in successful", "checked in successfully",
		"checkin succeeded", "checkin successful", "successfully checked in",
		"reward claimed", "claimed successfully",
	)
}
