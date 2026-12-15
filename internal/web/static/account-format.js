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

if (typeof module !== "undefined") module.exports = { formatAccountBalance };
