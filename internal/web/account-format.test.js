"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { formatMoney, formatMoneyRatio, formatAccountBalance, describeTakeoverAction, formatBatchCompletionSummary } = require("./static/account-format.js");

test("formatMoney always returns two decimals with half-up rounding and safely rejects empty or invalid values", () => {
  for (const [value, expected] of [
    [0, "0.00"],
    [-0, "0.00"],
    [-0.004, "0.00"],
    [2, "2.00"],
    [2.5, "2.50"],
    [0.125, "0.13"],
    ["0.125", "0.13"],
    [1.005, "1.01"],
    ["1.005", "1.01"],
    [1.236, "1.24"],
    [1.235, "1.24"],
    [2.675, "2.68"],
    [35.855, "35.86"],
    [-0.125, "-0.13"],
    [-1.005, "-1.01"],
    ["1.25e-1", "0.13"],
  ]) {
    assert.equal(formatMoney(value), expected);
  }
  for (const [num, den, expected] of [
    [0, 1_000_000, "0.00"],
    [125_000, 1_000_000, "0.13"],
    [1_005_000, 1_000_000, "1.01"],
    [1_235_000, 1_000_000, "1.24"],
    [2_675_000, 1_000_000, "2.68"],
    [35_855_000, 1_000_000, "35.86"],
    [62_500, 500_000, "0.13"],
    [-125_000, 1_000_000, "-0.13"],
  ]) {
    assert.equal(formatMoneyRatio(num, den), expected);
  }
  assert.equal(formatMoneyRatio(100, 0), null);
  assert.equal(formatMoney(null), null);
  assert.equal(formatMoney(""), null);
  assert.equal(formatMoney(false), null);
  assert.equal(formatMoney("not-a-number"), null);
  assert.equal(formatMoney(Infinity), null);
});

test("known quota rate includes zero and legacy omitted zero", () => {
  const metadata = { quota_per_unit: "1000000" };
  assert.equal(formatAccountBalance({ quota: 0, balance: "0.00", metadata }, "newapi"), "$0.00");
  assert.equal(formatAccountBalance({ balance: "0.00", metadata }, "newapi"), "$0.00");
  assert.equal(formatAccountBalance({ quota: 2500000, metadata }, "newapi"), "$2.50");
  assert.equal(formatAccountBalance({ quota: 1005000, metadata }, "newapi"), "$1.01");
  assert.equal(formatAccountBalance({ quota: 125000, metadata }, "newapi"), "$0.13");
  assert.equal(formatAccountBalance({ quota: null, metadata }, "newapi"), "—");
});

test("legacy decimals without a rate keep their value and disclose the unknown unit", () => {
  assert.equal(formatAccountBalance({ quota: 2500000, balance: "2.50" }, "newapi"), "2.50（单位未知）");
  assert.equal(formatAccountBalance({ quota: 0, balance: "0.00" }, "newapi"), "0.00（单位未知）");
});

test("preserve labeled, raw quota and Sub2API balances", () => {
  for (const balance of ["2500000 quota", "2500000 配额", "$2.50"]) {
    assert.equal(formatAccountBalance({ quota: 2500000, balance }, "newapi"), balance);
  }
  assert.equal(formatAccountBalance({ quota: 2500000 }, "newapi"), "2500000 配额");
  assert.equal(formatAccountBalance({ quota: 2500000, balance: "$2.5 USD" }, "newapi"), "$2.50 USD");
  assert.equal(formatAccountBalance({ balance: "2.5" }, "sub2api"), "$2.50 USD");
  assert.equal(formatAccountBalance({ balance: "1.005" }, "sub2api"), "$1.01 USD");
  assert.equal(formatAccountBalance({ balance: "0.125" }, "sub2api"), "$0.13 USD");
  assert.equal(formatAccountBalance({ balance: "1.236" }, "sub2api"), "$1.24 USD");
  assert.equal(formatAccountBalance({ balance: "bad" }, "sub2api"), "—");
  assert.equal(formatAccountBalance(null, "newapi"), "—");
});

test("describeTakeoverAction shows live takeover and dormant on-demand takeover", () => {
  const acc = { id: 8, name: "openminds", status: "challenge_required" };

  const live = describeTakeoverAction(acc, {
    account_id: 8, resident: true, alive: true, active: false, challenge: true,
  });
  assert.equal(live.mode, "live");
  assert.equal(live.label, "人工登录接管");

  const evicted = describeTakeoverAction(acc, {
    account_id: 8, resident: false, alive: false, active: false, challenge: true, resumable: true, state: "dormant", reason: "evicted",
  });
  assert.equal(evicted.mode, "dormant");
  assert.equal(evicted.label, "启动人工接管");
  assert.match(evicted.title, /让出/);

  const idleReclaimed = describeTakeoverAction(acc, {
    account_id: 8, resident: false, alive: false, active: false, login_required: true, resumable: true, state: "dormant", reason: "idle_reclaimed",
  });
  assert.equal(idleReclaimed.mode, "dormant");
  assert.match(idleReclaimed.title, /空闲/);

  // Even after restart with no in-memory session record, challenge_required stays actionable.
  const persistedOnly = describeTakeoverAction(acc, undefined);
  assert.equal(persistedOnly.mode, "dormant");
  assert.equal(persistedOnly.label, "启动人工接管");

  // Running or active sessions must not show takeover button.
  assert.equal(describeTakeoverAction(acc, { resident: true, alive: true, active: true, challenge: true }), null);
  assert.equal(describeTakeoverAction({ ...acc, status: "running" }, undefined), null);
  assert.equal(describeTakeoverAction(acc, undefined, true), null);
  assert.equal(describeTakeoverAction({ id: 1, name: "ok", status: "succeeded" }, undefined), null);
});

test("formatBatchCompletionSummary highlights accounts waiting for manual takeover", () => {
  const batchText = formatBatchCompletionSummary([
    { acc: { id: 1, name: "A", status: "succeeded" }, job: { status: "succeeded" } },
    { acc: { id: 2, name: "B", status: "already_checked_in" }, job: { status: "already_checked_in" } },
    { acc: { id: 8, name: "openminds", status: "challenge_required" }, job: { account_id: 8, status: "challenge_required" } },
  ]);
  assert.match(batchText, /成功 1 个/);
  assert.match(batchText, /今日已签 1 个/);
  assert.match(batchText, /待人工验证 1 个（openminds）/);
  assert.match(batchText, /启动人工接管/);

  const singleText = formatBatchCompletionSummary([
    { acc: { id: 8, name: "openminds", status: "challenge_required" }, job: { status: "challenge_required" } },
  ]);
  assert.match(singleText, /「openminds」待人工验证/);
  assert.match(singleText, /启动人工接管/);
});
