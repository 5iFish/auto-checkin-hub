"use strict";

function formatAccountBalance(profile, siteType) {
  if (!profile) return "—";
  const balance = String(profile.balance ?? "").trim();
  if (siteType === "sub2api") return balance ? `$${balance} USD` : "—";

  const perUnit = Number(profile.metadata?.quota_per_unit);
  const quota = profile.quota;
  if (Number.isFinite(perUnit) && perUnit > 0) {
    if (Number.isFinite(quota)) return `$${(quota / perUnit).toFixed(2)}`;
    // Older cached profiles omitted a zero quota when serialized.
    if (/^0(?:\.0+)?$/.test(balance)) return "$0.00";
  }
  if (!balance) return Number.isFinite(quota) ? `${quota} 配额` : "—";
  if (balance.startsWith("$") || /\bquota\b/i.test(balance) || balance.includes("配额")) return balance;
  // A legacy decimal without its conversion rate has no reliable unit.
  return `${balance}（单位未知）`;
}

function describeTakeoverAction(account, session, isRunning = false) {
  if (!account || isRunning || account.status === "running" || session?.active) return null;
  if (session?.resident && session.alive && !session.active && (session.login_required || session.challenge)) {
    return {
      mode: "live",
      label: "人工登录接管",
      title: "当前常驻浏览器等待人工登录或验证",
    };
  }
  const dormantBlocked = Boolean(session?.resumable && !session.active && (session.login_required || session.challenge));
  if (dormantBlocked || account.status === "challenge_required") {
    const reasonHint = session?.reason === "evicted"
      ? "原验证浏览器已让出单浏览器槽位，点击按需拉起独立浏览器继续验证"
      : session?.reason === "idle_reclaimed"
        ? "原验证浏览器已因空闲自动回收，点击按需拉起独立浏览器继续验证"
        : "点击按需拉起该账号独立浏览器完成人工验证";
    return {
      mode: "dormant",
      label: "启动人工接管",
      title: reasonHint,
    };
  }
  return null;
}

function formatBatchCompletionSummary(completedJobs, labelForStatus) {
  if (!Array.isArray(completedJobs) || completedJobs.length === 0) return "";
  const statusLabel = typeof labelForStatus === "function" ? labelForStatus : (s) => String(s || "unknown");
  if (completedJobs.length === 1) {
    const { acc, job } = completedJobs[0];
    const name = acc?.name ? `「${acc.name}」` : "";
    const status = job?.status || acc?.status || "unknown";
    const ev = job?.evidence_level && job.evidence_level !== "none" ? `（证据：${job.evidence_level}）` : "";
    const reward = job?.reward ? `，奖励：${job.reward}` : "";
    if (status === "succeeded") return `${name}签到完成：${job?.message || "成功"}${reward}${ev}`;
    if (status === "already_checked_in") return `${name}今日已签：${job?.message || "今天已签到"}${reward}${ev}`;
    if (status === "challenge_required") {
      return `${name}待人工验证，请点击「启动人工接管」完成验证。`;
    }
    return `${name}签到状态：${statusLabel(status)}。${job?.error || job?.message || acc?.last_error || ""}`;
  }
  const statuses = completedJobs.map(({ job, acc }) => job?.status || acc?.status);
  const ok = statuses.filter((status) => status === "succeeded").length;
  const already = statuses.filter((status) => status === "already_checked_in").length;
  const manualItems = completedJobs.filter(({ job, acc }) => (job?.status || acc?.status) === "challenge_required");
  const failed = statuses.length - ok - already - manualItems.length;
  if (manualItems.length > 0) {
    const names = manualItems
      .map(({ acc, job }) => acc?.name || (job?.account_id ? `#${job.account_id}` : ""))
      .filter(Boolean)
      .join("、");
    const targetHint = names ? `（${names}）` : "";
    return `签到完成：成功 ${ok} 个，今日已签 ${already} 个，待人工验证 ${manualItems.length} 个${targetHint}，失败 ${failed} 个。请点击对应账号的「启动人工接管」完成验证。`;
  }
  return `签到完成：成功 ${ok} 个，今日已签 ${already} 个，异常 ${failed} 个。`;
}

if (typeof module !== "undefined") {
  module.exports = { formatAccountBalance, describeTakeoverAction, formatBatchCompletionSummary };
}
