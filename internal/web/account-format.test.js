"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { formatAccountBalance } = require("./static/account-format.js");

test("known quota rate includes zero and legacy omitted zero", () => {
  const metadata = { quota_per_unit: "1000000" };
  assert.equal(formatAccountBalance({ quota: 0, balance: "0.00", metadata }, "newapi"), "$0.00");
  assert.equal(formatAccountBalance({ balance: "0.00", metadata }, "newapi"), "$0.00");
  assert.equal(formatAccountBalance({ quota: 2500000, metadata }, "newapi"), "$2.50");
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
  assert.equal(formatAccountBalance({ balance: "2.50" }, "sub2api"), "$2.50 USD");
  assert.equal(formatAccountBalance(null, "newapi"), "—");
});
