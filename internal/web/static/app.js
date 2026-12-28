(() => {
  const tokenKey = "ach-session";
  const dialog = document.querySelector("#login-dialog");
  const loginForm = document.querySelector("#login-form");
  const loginError = document.querySelector("#login-error");
  const logoutButton = document.querySelector("#logout");
  const settingsForm = document.querySelector("#settings-form");
  const settingsMessage = document.querySelector("#settings-message");
  const accountsMessage = document.querySelector("#accounts-message");
  const accountsList = document.querySelector("#accounts-list");
  const accountDialog = document.querySelector("#account-dialog");
  const accountForm = document.querySelector("#account-form");
  const historyDialog = document.querySelector("#history-dialog");
  let schedule = { checkin_at: "09:00", jitter_minutes: 10, timezone: "Asia/Shanghai" };
  let accountCapabilities = typeof AccountEditor !== "undefined" ? AccountEditor.DEFAULT_ACCOUNT_CAPABILITIES : { sites: {} };
  let proxies = [];
  let editingAccount = null;
  let statsWindow = "7d";
  let statsDim = "account";
  let statsData = null;
  let statsSeq = 0;
  let refreshIntervalSeconds = 0;
  const dashboardRefreshIntervals = [0, 900, 1800, 3600, 7200];
  let dashboardRefreshTimer = null;
  let dashboardRefreshInFlight = false;
  let latestAccounts = [];
  let persistentBrowserSessions = new Map();
  let activeBrowserTakeover = null;
  const activeRunStarts = new Map();
  const activeJobIDs = new Map();
  const finishedRuns = new Map();
  let pollTimer = null;
  let elapsedTimer = null;
  let pollInFlight = false;
  let pollSequence = 0;
  let pollEpoch = 0;
  let accountLoadSequence = 0;
  let accountStateEpoch = 0;
  let authEpoch = 0;
  let pollErrorStreak = 0;

  const API_DEFAULT_TIMEOUT_MS = 15000;
  const API_LONG_TIMEOUT_MS = 125000;
  const POLL_BASE_INTERVAL_MS = 2500;
  const POLL_MAX_BACKOFF_MS = 15000;
  const TERMINAL_JOB_STATUSES = new Set(["succeeded", "already_checked_in", "unknown", "failed", "challenge_required", "waf_cooldown"]);

  const STATS_COLORS = ["#158058", "#2563eb", "#d97706", "#be185d", "#0891b2", "#7c3aed"];
  const STATS_OTHER_COLOR = "#94a3b8";
  const STATS_AGGREGATE_COLOR = "#0f766e";
  const SVG_NS = "http://www.w3.org/2000/svg";

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function svgNode(tag, attrs = {}) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  }

  function svgText(x, y, text, cls) {
    const node = svgNode("text", { x, y });
    if (cls) node.setAttribute("class", cls);
    node.textContent = String(text ?? "");
    return node;
  }

  function fmtCompact(value) {
    const v = Number(value ?? 0);
    if (!Number.isFinite(v)) return "0";
    if (v >= 1e9) return `${(v / 1e9).toFixed(2)}B`;
    if (v >= 1e6) return `${(v / 1e6).toFixed(2)}M`;
    if (v >= 1e3) return `${(v / 1e3).toFixed(1)}K`;
    return v === Math.floor(v) ? String(v) : v.toFixed(1);
  }

  function fmtDateTime(value) {
    if (!value || String(value).startsWith("0001-")) return "尚无记录";
    const d = new Date(typeof value === "number" ? value * 1000 : value);
    return Number.isNaN(d.getTime()) ? "时间未知" : d.toLocaleString("zh-CN", { hour12: false });
  }

  function fmtSlot(ts) {
    return new Date(ts * 1000).toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  }

  function ratioPct(num, den) {
    return den > 0 ? `${((num / den) * 100).toFixed(2)}%` : "—";
  }

  function middleEllipsis(text, max = 28) {
    const chars = [...String(text ?? "")];
    if (chars.length <= max) return chars.join("");
    const keep = max - 1;
    const head = Math.ceil(keep / 2);
    const tail = keep - head;
    return `${chars.slice(0, head).join("")}…${chars.slice(-tail).join("")}`;
  }

  function lighten(hex, ratio) {
    const n = parseInt(hex.slice(1), 16);
    const mix = (c) => Math.round(c + (255 - c) * ratio);
    return `#${[mix((n >> 16) & 255), mix((n >> 8) & 255), mix(n & 255)]
      .map((v) => v.toString(16).padStart(2, "0"))
      .join("")}`;
  }

  const charW = (ch) => (/[一-鿿]/.test(ch) ? 11 : 6.2);

  function truncateLabel(text, maxPx) {
    const chars = [...String(text ?? "")];
    const budget = Math.max(0, maxPx - 12);
    let total = 0;
    for (const ch of chars) total += charW(ch);
    if (total <= budget) return chars.join("");
    let head = "";
    let tail = "";
    let hw = 0;
    let tw = 0;
    let i = 0;
    let j = chars.length - 1;
    while (i <= j) {
      if (hw <= tw) {
        const cw = charW(chars[i]);
        if (hw + tw + cw <= budget) {
          head += chars[i];
          hw += cw;
          i += 1;
          continue;
        }
      }
      const cw = charW(chars[j]);
      if (hw + tw + cw <= budget) {
        tail = chars[j] + tail;
        tw += cw;
        j -= 1;
        continue;
      }
      break;
    }
    return `${head}…${tail}`;
  }

  function healthColor(rate) {
    const stops = [[220, 68, 68], [240, 178, 36], [24, 152, 98]];
    const seg = rate < 0.5 ? 0 : 1;
    const t = seg === 0 ? rate * 2 : (rate - 0.5) * 2;
    return `rgb(${stops[seg].map((v, idx) => Math.round(v + (stops[seg + 1][idx] - v) * t)).join(", ")})`;
  }

  function renderSiteLink(rawUrl) {
    const link = el("a", rawUrl || "—", "account-site-link");
    try {
      const parsed = new URL(String(rawUrl || ""));
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        link.href = parsed.href;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = `${parsed.href}\u00A0↗`;
      }
    } catch {
      // Ignore malformed URLs and render as plain text.
    }
    return link;
  }

  function healthErrorLabel(code) {
    const map = {
      health_truncated: "日志超过读取上限，数据不完整",
      error_logs_unavailable: "站点不支持错误日志过滤，数据不完整",
      unsupported_site: "站点接口不支持 30 分钟分桶健康度",
    };
    return map[code] || code;
  }

  function renderAccountHealth(account) {
    const wrap = el("div", undefined, "account-health");
    const h = account.usage_stats?.health || null;
    const isCount = (n) => Number.isSafeInteger(n) && n >= 0;
    const windowValid = h && Number.isSafeInteger(h.start) && h.start > 0 && h.end - h.start === 86400;
    const countsValid = Boolean(
      windowValid
      && Array.isArray(h.buckets)
      && h.buckets.length === 48
      && isCount(h.success)
      && isCount(h.failed)
      && h.buckets.every((b, idx) => b && b.start === h.start + idx * 1800 && isCount(b.success) && isCount(b.failed))
    );
    const known = Boolean(countsValid && h.complete === true && !h.error);
    const total = known ? h.success + h.failed : 0;
    const rateText = total ? `${((h.success / total) * 100).toFixed(1)}%` : null;
    const start = windowValid ? h.start : Math.floor(Date.now() / 1000) - 86400;
    const end = start + 86400;

    const head = el("div", undefined, "health-head");
    head.append(el("span", "近 24 小时请求状态", "health-title"));
    const summaryText = known
      ? (rateText ? `请求成功率 ${rateText}（成功 ${h.success} · 错误 ${h.failed}）` : "暂无请求记录")
      : (h ? "数据不完整 / 接口不支持" : "等待刷新");
    head.append(el("span", summaryText, "health-summary"));
    const metaParts = [];
    if (h?.error) metaParts.push(healthErrorLabel(h.error));
    if (h?.synced_at && !String(h.synced_at).startsWith("0001-")) {
      metaParts.push(`更新于 ${fmtDateTime(h.synced_at)}`);
    } else if (!h) {
      metaParts.push("点击「刷新数据」采集请求健康条");
    }
    head.append(el("span", metaParts.join(" · "), "health-meta"));
    wrap.append(head);

    const track = el("div", undefined, "health-track");
    track.setAttribute("role", "group");
    track.setAttribute("aria-label", `${account.name} 近 24 小时请求健康条，支持鼠标悬浮、点击或左右方向键查看分段`);
    const tip = el("div", undefined, "health-tooltip");
    tip.id = `health-tip-${account.id}`;
    tip.setAttribute("role", "tooltip");
    tip.hidden = true;
    wrap.append(track, tip);

    const blocks = [];
    let selected = -1;
    function hideTip() {
      tip.hidden = true;
      selected = -1;
    }
    function showTip(idx) {
      selected = idx;
      const b = countsValid ? h.buckets[idx] : { success: 0, failed: 0 };
      const n = b.success + b.failed;
      const detail = known
        ? (n ? `成功 ${b.success} · 错误 ${b.failed} · 成功率 ${((b.success / n) * 100).toFixed(1)}%` : "该时段暂无请求记录")
        : (countsValid
          ? `数据不完整 · 已读取成功 ${b.success} · 错误 ${b.failed}${h?.error ? `\n${healthErrorLabel(h.error)}` : ""}`
          : "数据不完整或站点接口不支持");
      tip.textContent = `${fmtSlot(start + idx * 1800)} – ${fmtSlot(start + (idx + 1) * 1800)}\n${detail}`;
      tip.hidden = false;
      const rect = blocks[idx].getBoundingClientRect();
      const size = tip.getBoundingClientRect();
      const vw = window.innerWidth || 1024;
      const vh = window.innerHeight || 768;
      tip.style.left = `${Math.max(8, Math.min(rect.left, vw - size.width - 8))}px`;
      tip.style.top = `${Math.max(8, Math.min(rect.top > size.height + 12 ? rect.top - size.height - 8 : rect.bottom + 8, vh - size.height - 8))}px`;
    }

    for (let i = 0; i < 48; i += 1) {
      const b = countsValid ? h.buckets[i] : { success: 0, failed: 0 };
      const n = b.success + b.failed;
      const state = !known ? "unknown" : !n ? "idle" : !b.failed ? "success" : !b.success ? "failure" : "mixed";
      const block = el("button", undefined, "health-block");
      block.type = "button";
      block.tabIndex = i === 0 ? 0 : -1;
      block.dataset.state = state;
      block.dataset.index = String(i);
      block.setAttribute("aria-describedby", tip.id);
      block.setAttribute(
        "aria-label",
        `${fmtSlot(start + i * 1800)} 至 ${fmtSlot(start + (i + 1) * 1800)} · ${known ? (n ? `成功 ${b.success}，错误 ${b.failed}` : "暂无请求记录") : "数据不完整"}`
      );
      if (known && n > 0) block.style.backgroundColor = healthColor(b.success / n);
      block.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse") showTip(i); });
      block.addEventListener("pointerleave", (e) => { if (e.pointerType === "mouse") hideTip(); });
      block.addEventListener("click", () => {
        if (selected === i && !tip.hidden) hideTip();
        else showTip(i);
      });
      block.addEventListener("focus", () => {
        blocks.forEach((node, idx) => { node.tabIndex = idx === i ? 0 : -1; });
        showTip(i);
      });
      block.addEventListener("blur", hideTip);
      block.addEventListener("keydown", (e) => {
        let target;
        if (e.key === "ArrowRight") target = Math.min(47, i + 1);
        else if (e.key === "ArrowLeft") target = Math.max(0, i - 1);
        else if (e.key === "Home") target = 0;
        else if (e.key === "End") target = 47;
        else if (e.key === "Escape") { hideTip(); return; }
        if (target !== undefined) {
          e.preventDefault();
          blocks[target].focus();
        }
      });
      blocks.push(block);
      track.append(block);
    }

    const foot = el("div", undefined, "health-foot");
    foot.append(
      el("span", fmtSlot(start), "health-time"),
      el("span", "基于站点日志 · 每格 30 分钟", "health-source"),
      el("span", fmtSlot(end), "health-time")
    );
    wrap.append(foot);

    const models = Array.isArray(account.models) ? account.models : [];
    const modelsWrap = el(models.length ? "details" : "div", undefined, "health-models");
    const modelsHead = el(models.length ? "summary" : "span", models.length ? `可用模型（${models.length}）` : "可用模型 · 尚未采集");
    if (models.length) modelsHead.append(el("span", models.slice(0, 3).join(" · "), "model-preview"));
    modelsWrap.append(modelsHead);
    if (models.length) {
      const chips = el("div", undefined, "model-chips");
      for (const name of models) {
        const chip = el("span", name, "model-chip");
        chip.title = name;
        chips.append(chip);
      }
      modelsWrap.append(chips);
    }
    wrap.append(modelsWrap);
    return wrap;
  }

  function setStatsHl(host, key) {
    if (!host) return;
    for (const node of host.querySelectorAll("[data-hl-key]")) {
      const on = key !== null && node.getAttribute("data-hl-key") === key;
      node.classList.toggle("is-hl", on);
      node.classList.toggle("is-dim", key !== null && !on);
    }
  }

  function hideStatsTip() {
    const tip = document.querySelector("#stats-tooltip");
    if (tip) tip.hidden = true;
  }

  function showStatsTip(ev, title, rows, sub) {
    const tip = document.querySelector("#stats-tooltip");
    if (!tip) return;
    tip.replaceChildren();
    tip.append(el("strong", title));
    for (const r of rows) {
      const line = el("div", undefined, "tip-row");
      const dot = el("span", undefined, "stats-dot");
      dot.style.background = r.color;
      line.append(dot, el("span", r.text));
      tip.append(line);
    }
    if (sub) tip.append(el("div", sub, "stats-sub"));
    tip.hidden = false;
    const maxX = (window.innerWidth || 1200) - 320;
    const maxY = (window.innerHeight || 800) - 190;
    tip.style.left = `${Math.max(8, Math.min((ev?.clientX ?? 0) + 14, maxX))}px`;
    tip.style.top = `${Math.max(8, Math.min((ev?.clientY ?? 0) + 16, maxY))}px`;
  }

  function modelColorMap(summary) {
    const map = new Map();
    const models = summary?.models || [];
    models.forEach((m, i) => {
      map.set(m.model, i < STATS_COLORS.length ? STATS_COLORS[i] : STATS_OTHER_COLOR);
    });
    return map;
  }

  function buildStatsRows(summary, dim) {
    if (!summary) return [];
    const total = summary.totals?.total_tokens || 0;
    const pal = modelColorMap(summary);
    const src = dim === "account" ? (summary.accounts || []) : (summary.models || []);
    return [...src]
      .filter((x) => (x.total_tokens || 0) > 0 || (x.calls || 0) > 0)
      .sort((a, b) => (b.total_tokens || 0) - (a.total_tokens || 0))
      .map((x, idx) => {
        const full = dim === "account" ? (x.name || `#${x.account_id}`) : x.model;
        return {
          key: dim === "account" ? `acc-${x.account_id}` : x.model,
          name: middleEllipsis(full),
          full,
          siteType: dim === "account" ? (x.site_type || "") : "",
          site: dim === "account" ? (x.base_url || "") : "",
          tokens: x.total_tokens || 0,
          calls: x.calls || 0,
          prompt: x.prompt_tokens || 0,
          cache: x.cache_tokens || 0,
          cost: x.cost_usd || 0,
          costKnown: dim === "account" ? x.cost_known !== false : !summary.partial_cost || (x.cost_usd || 0) > 0,
          rpm: x.avg_rpm || 0,
          tpm: x.avg_tpm || 0,
          share: total > 0 ? ((x.total_tokens || 0) / total) * 100 : 0,
          color: dim === "model"
            ? (pal.get(x.model) || STATS_OTHER_COLOR)
            : (idx < STATS_COLORS.length ? STATS_COLORS[idx] : STATS_OTHER_COLOR),
        };
      });
  }

  function bucketLabel(start) {
    const d = new Date(start * 1000);
    if (statsWindow === "24h") return `${String(d.getHours()).padStart(2, "0")}:00`;
    return `${d.getMonth() + 1}/${d.getDate()}`;
  }

  function renderDonut(rows, total) {
    const host = document.querySelector("#stats-donut");
    if (!host) return;
    host.replaceChildren();
    const W = 440;
    const H = 252;
    const cx = 220;
    const cy = 126;
    const r = 76;
    const sw = 28;
    const circ = 2 * Math.PI * r;
    const svg = svgNode("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "用量占比环形图" });
    const defs = svgNode("defs");
    svg.append(defs);

    const sorted = [...rows].filter((x) => x.tokens > 0).sort((a, b) => b.tokens - a.tokens);
    let slices = sorted;
    if (sorted.length > 6) {
      const rest = sorted.slice(6);
      slices = [
        ...sorted.slice(0, 6),
        {
          key: "__other__",
          name: "其他",
          full: `其他（${rest.length} 项）`,
          tokens: rest.reduce((q, v) => q + v.tokens, 0),
          calls: rest.reduce((q, v) => q + v.calls, 0),
          prompt: rest.reduce((q, v) => q + v.prompt, 0),
          cache: rest.reduce((q, v) => q + v.cache, 0),
          cost: rest.reduce((q, v) => q + v.cost, 0),
          costKnown: true,
          share: rest.reduce((q, v) => q + v.share, 0),
          color: STATS_OTHER_COLOR,
        },
      ];
    }

    if (!slices.length || total <= 0) {
      svg.append(svgNode("circle", { cx, cy, r, fill: "none", stroke: "#e6ede9", "stroke-width": sw }));
      svg.append(svgText(cx, cy + 4, "暂无用量数据", "donut-caption"));
      host.append(svg);
      return;
    }

    let acc = 0;
    const labelSeeds = [];
    slices.forEach((seg, i) => {
      const gid = `achDonutGrad${i}`;
      const grad = svgNode("linearGradient", { id: gid, x1: "0%", y1: "0%", x2: "100%", y2: "100%" });
      grad.append(
        svgNode("stop", { offset: "0%", "stop-color": lighten(seg.color, 0.35) }),
        svgNode("stop", { offset: "100%", "stop-color": seg.color })
      );
      defs.append(grad);

      const len = (seg.share / 100) * circ;
      const mid = -90 + ((acc + len / 2) / circ) * 360;
      const g = svgNode("g", { transform: `rotate(-90 ${cx} ${cy})` });
      const circle = svgNode("circle", {
        cx,
        cy,
        r,
        fill: "none",
        stroke: `url(#${gid})`,
        "stroke-width": sw,
        "stroke-dasharray": `${Math.max(len - 2, 0.8)} ${Math.max(circ - len + 2, 0)}`,
        "stroke-dashoffset": -acc,
        "stroke-linecap": "butt",
        "data-hl-key": seg.key,
        class: "donut-seg",
      });
      circle.addEventListener("mouseenter", () => {
        circle.style.transform = `translate(${Math.cos((mid * Math.PI) / 180) * 9}px, ${Math.sin((mid * Math.PI) / 180) * 9}px)`;
        setStatsHl(host, seg.key);
      });
      circle.addEventListener("mousemove", (ev) => {
        showStatsTip(
          ev,
          seg.full || seg.name,
          [{ color: seg.color, text: `${fmtCompact(seg.tokens)} tokens · ${seg.share.toFixed(2)}%` }],
          `缓存率 ${ratioPct(seg.cache, seg.prompt)} · 请求 ${fmtCompact(seg.calls)} · 折算 ${seg.costKnown ? `$${formatMoney(seg.cost) ?? "0.00"}` : "—"}`
        );
      });
      circle.addEventListener("mouseleave", () => {
        circle.style.transform = "";
        setStatsHl(host, null);
        hideStatsTip();
      });
      g.append(circle);
      svg.append(g);

      if (seg.share >= 0.8) {
        const rad = (mid * Math.PI) / 180;
        const side = Math.cos(rad) >= 0 ? 1 : -1;
        labelSeeds.push({
          seg,
          side,
          anchorX: cx + Math.cos(rad) * (r + sw / 2),
          anchorY: cy + Math.sin(rad) * (r + sw / 2),
          elbowX: cx + side * (r + sw / 2 + 8),
          textX: cx + side * (r + sw / 2 + 16),
          y: cy + Math.sin(rad) * (r + sw / 2 + 10),
        });
      }
      acc += len;
    });

    for (const side of [-1, 1]) {
      const top = 16;
      const bottom = H - 16;
      const gap = 18;
      const cap = Math.max(1, Math.floor((bottom - top) / gap));
      const col = labelSeeds
        .filter((l) => l.side === side)
        .sort((a, b) => b.seg.share - a.seg.share)
        .slice(0, cap)
        .sort((a, b) => a.y - b.y);
      let prev = top - gap;
      col.forEach((l) => { l.y = Math.max(l.y, prev + gap); prev = l.y; });
      let next = bottom + gap;
      for (let i = col.length - 1; i >= 0; i -= 1) {
        col[i].y = Math.min(col[i].y, next - gap);
        next = col[i].y;
      }
      for (const l of col) {
        const line = svgNode("polyline", {
          points: `${l.anchorX.toFixed(1)},${l.anchorY.toFixed(1)} ${l.elbowX.toFixed(1)},${l.y.toFixed(1)} ${l.textX.toFixed(1)},${l.y.toFixed(1)}`,
          fill: "none",
          stroke: l.seg.color,
          "stroke-width": 1,
          "data-hl-key": l.seg.key,
          class: "donut-label-line",
        });
        const pctText = ` ${l.seg.share.toFixed(1)}%`;
        const avail = Math.max(24, (l.side === 1 ? W - 10 - l.textX : l.textX - 10) - pctText.length * 6.5);
        const text = svgText(l.textX, l.y + 3.5, `${truncateLabel(l.seg.name, avail)}${pctText}`, "donut-label");
        text.setAttribute("text-anchor", l.side === 1 ? "start" : "end");
        text.setAttribute("data-hl-key", l.seg.key);
        svg.append(line, text);
      }
    }

    svg.append(
      svgText(cx, cy - 4, fmtCompact(total), "donut-total"),
      svgText(cx, cy + 17, "tokens", "donut-caption")
    );
    host.append(svg);
  }

  function trendCategoryKey(token) {
    return token.aggregate ? `aggregate:${token.model}` : token.model;
  }

  function trendCategoryOrder(a, b) {
    if (a.total !== b.total) return b.total - a.total;
    if (a.model !== b.model) return a.model < b.model ? -1 : 1;
    return Number(a.aggregate) - Number(b.aggregate);
  }

  function buildTrendLayout(summary) {
    const buckets = Array.isArray(summary?.series) ? summary.series : [];
    const totals = new Map();
    const bucketValues = buckets.map((bucket) => {
      const values = new Map();
      for (const token of bucket.tokens || []) {
        const model = String(token.model || "");
        const value = Number(token.tokens || 0);
        if (!model || value <= 0) continue;
        const normalized = { model, aggregate: Boolean(token.aggregate) };
        const key = trendCategoryKey(normalized);
        values.set(key, (values.get(key) || 0) + value);
        let category = totals.get(key);
        if (!category) {
          category = { ...normalized, key, total: 0 };
          totals.set(key, category);
        }
        category.total += value;
      }
      return values;
    });

    const ranked = [...totals.values()].sort(trendCategoryOrder);
    const visible = ranked.slice(0, STATS_COLORS.length);
    if (ranked.length > STATS_COLORS.length) {
      for (const aggregate of ranked.filter((category) => category.aggregate)) {
        if (visible.includes(aggregate)) continue;
        let replaceAt = -1;
        for (let idx = visible.length - 1; idx >= 0; idx--) {
          if (!visible[idx].aggregate) {
            replaceAt = idx;
            break;
          }
        }
        if (replaceAt >= 0) visible[replaceAt] = aggregate;
      }
      visible.sort(trendCategoryOrder);
    }

    let modelColorIndex = 0;
    for (const category of visible) {
      category.color = category.aggregate
        ? STATS_AGGREGATE_COLOR
        : STATS_COLORS[modelColorIndex++ % STATS_COLORS.length];
    }

    const visibleKeys = new Set(visible.map((category) => category.key));
    const hidden = ranked.filter((category) => !visibleKeys.has(category.key));
    const categories = [...visible];
    if (hidden.length) {
      categories.push({
        key: "trend:other",
        label: `其他 ${hidden.length}${ranked.some((category) => category.aggregate) ? " 项" : " 个模型"}`,
        color: STATS_OTHER_COLOR,
        hiddenKeys: new Set(hidden.map((category) => category.key)),
      });
    }
    return { categories, bucketValues };
  }

  function renderLegend(layout) {
    const legend = document.querySelector("#stats-legend");
    const barsHost = document.querySelector("#stats-bars");
    if (!legend) return;
    legend.replaceChildren();
    for (const category of layout.categories) {
      const item = el("span", undefined, "legend-item");
      item.setAttribute("data-hl-key", category.key);
      const swatch = el("span", undefined, "legend-swatch");
      swatch.style.background = category.color;
      const name = category.label || category.model;
      const label = el("span", middleEllipsis(name, 24));
      label.title = category.model || name;
      item.append(swatch, label);
      item.addEventListener("mouseenter", () => {
        setStatsHl(barsHost, category.key);
        setStatsHl(legend, category.key);
      });
      item.addEventListener("mouseleave", () => {
        setStatsHl(barsHost, null);
        setStatsHl(legend, null);
      });
      legend.append(item);
    }
  }

  function renderBars(summary, layout) {
    const host = document.querySelector("#stats-bars");
    if (!host) return;
    host.replaceChildren();
    const series = summary?.series || [];
    if (!series.length) {
      host.append(el("p", "暂无时间分桶用量数据", "stats-empty"));
      return;
    }
    const W = 640;
    const H = 248;
    const padL = 56;
    const padR = 12;
    const padT = 14;
    const padB = 28;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const barValues = series.map((bucket, idx) => layout.categories.map((category) => {
      const values = layout.bucketValues[idx] || new Map();
      if (!category.hiddenKeys) return { category, tokens: values.get(category.key) || 0 };
      let tokens = 0;
      for (const key of category.hiddenKeys) tokens += values.get(key) || 0;
      return { category, tokens };
    }));
    const totals = barValues.map((values) => values.reduce((sum, item) => sum + item.tokens, 0));
    const max = Math.max(...totals, 1);
    const svg = svgNode("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "模型按时间分桶堆叠用量图" });

    for (const frac of [0, 0.5, 1]) {
      const y = padT + plotH * (1 - frac);
      svg.append(svgNode("line", { x1: padL, y1: y, x2: W - padR, y2: y, stroke: "#e5ece8", "stroke-width": 1 }));
      const tick = svgText(padL - 8, y + 4, fmtCompact(max * frac), "axis");
      tick.setAttribute("text-anchor", "end");
      svg.append(tick);
    }

    const step = plotW / series.length;
    const bw = Math.max(4, Math.min(step * 0.62, 56));
    const every = Math.max(1, Math.ceil(series.length / 10));

    series.forEach((b, idx) => {
      const x = padL + step * idx + (step - bw) / 2;
      let acc = 0;
      for (const item of barValues[idx]) {
        const hgt = (item.tokens / max) * plotH;
        if (hgt <= 0) continue;
        const segGap = acc > 0 && hgt > 3 ? 1.5 : 0;
        svg.append(svgNode("rect", {
          x,
          y: padT + plotH - acc - hgt,
          width: bw,
          height: Math.max(1, hgt - segGap),
          rx: acc + hgt >= (totals[idx] / max) * plotH - 0.5 ? 2.5 : 0,
          fill: item.category.color,
          "data-hl-key": item.category.key,
          class: "bar-seg",
        }));
        acc += hgt;
      }
      if (idx % every === 0 || idx === series.length - 1) {
        const label = svgText(padL + step * idx + step / 2, H - 8, bucketLabel(b.start), "axis");
        label.setAttribute("text-anchor", "middle");
        svg.append(label);
      }
      const zone = svgNode("rect", {
        x: padL + step * idx,
        y: padT,
        width: step,
        height: plotH,
        fill: "transparent",
        class: "bar-zone",
      });
      zone.addEventListener("mousemove", (ev) => {
        const tipRows = barValues[idx].filter((item) => item.tokens > 0).map((item) => ({
          color: item.category.color,
          text: `${item.category.label || item.category.model} · ${fmtCompact(item.tokens)} (${totals[idx] > 0 ? ((item.tokens / totals[idx]) * 100).toFixed(1) : "0.0"}%)`,
        }));
        if (!tipRows.length) tipRows.push({ color: "#cbd5e1", text: "该时段暂无消费记录" });
        showStatsTip(ev, `${bucketLabel(b.start)} · 合计 ${fmtCompact(totals[idx])} tokens`, tipRows, null);
      });
      zone.addEventListener("mouseleave", hideStatsTip);
      svg.append(zone);
    });

    host.append(svg);
  }

  function renderStatsRows(host, rows, hlHost, showSiteTag) {
    if (!host) return;
    host.replaceChildren();
    if (!rows.length) {
      host.append(el("p", "暂无排行数据", "stats-empty"));
      return;
    }
    rows.forEach((r, i) => {
      const item = el("div", undefined, "rank-item");
      item.style.setProperty("--rank-color", r.color);
      item.addEventListener("mouseenter", () => {
        item.classList.add("is-hl");
        setStatsHl(hlHost, r.key);
      });
      item.addEventListener("mouseleave", () => {
        item.classList.remove("is-hl");
        setStatsHl(hlHost, null);
      });

      const top = el("div", undefined, "rank-top");
      const nameWrap = el("div", undefined, "rank-name-wrap");
      const name = el("strong", r.name, "rank-name");
      name.title = r.site ? `${r.full} · ${r.site}` : r.full;
      nameWrap.append(name);
      if (showSiteTag && r.siteType) {
        const tag = el("span", r.siteType, `rank-site-tag ${r.siteType === "sub2api" ? "is-sub2api" : ""}`);
        nameWrap.append(tag);
      }
      top.append(
        el("span", String(i + 1), "rank-no"),
        el("span", undefined, "rank-color"),
        nameWrap,
        el("strong", fmtCompact(r.tokens), "rank-tokens"),
        el("span", `${r.share.toFixed(2)}%`, "rank-share")
      );

      const track = el("div", undefined, "rank-track");
      const fill = el("span");
      fill.style.width = `${Math.max(0, Math.min(100, r.share))}%`;
      track.append(fill);

      const metrics = el("div", undefined, "rank-metrics");
      const met = (label, value, strongCls) => {
        const span = el("span");
        span.append(`${label} `, el("strong", value, strongCls));
        return span;
      };
      const costText = r.costKnown ? `$${formatMoney(r.cost) ?? "0.00"}` : "—";
      metrics.append(
        met("缓存率", ratioPct(r.cache, r.prompt), "rank-strong-cache"),
        met("请求数", fmtCompact(r.calls)),
        met("折算消耗", costText),
        met("RPM", r.rpm.toFixed(2)),
        met("TPM", fmtCompact(r.tpm))
      );

      item.append(top, track, metrics);
      host.append(item);
    });
  }

  function renderUsageSummary() {
    const metaEl = document.querySelector("#stats-meta");
    if (!statsData) {
      if (metaEl) metaEl.textContent = "暂无用量统计数据";
      return;
    }
    const s = statsData;
    const totals = s.totals || {};
    const parts = [
      `数据截至 ${fmtDateTime(s.synced_at)}`,
      s.from_cache ? "已缓存" : "实时刷新",
    ];
    if (s.truncated) parts.push("已达分页上限，统计不完整");
    if (s.failed_count > 0) {
      const names = (s.failed || []).map((f) => f.name || `#${f.account_id}`).slice(0, 3).join("、");
      parts.push(`${s.failed_count} 个账号拉取失败${names ? `（${names}${s.failed_count > 3 ? " 等" : ""}）` : ""}，当前为部分数据`);
    }
    if (s.partial_cost) parts.push("部分站点未公布汇率，折算消耗不含该站点");
    if (metaEl) {
      metaEl.textContent = parts.join(" · ");
      metaEl.classList.toggle("is-warn", Boolean(s.partial || s.failed_count > 0));
    }

    const totalTokens = totals.total_tokens || 0;
    document.querySelector("#kpi-tokens").textContent = fmtCompact(totalTokens);
    document.querySelector("#kpi-tokens-sub").textContent = `输入 ${fmtCompact(totals.prompt_tokens)} · 输出 ${fmtCompact(totals.completion_tokens)}`;
    document.querySelector("#kpi-calls").textContent = fmtCompact(totals.calls);
    document.querySelector("#kpi-calls-sub").textContent = `${s.succeeded_count ?? 0}/${s.account_count ?? 0} 个账号成功汇总`;
    document.querySelector("#kpi-cache").textContent = ratioPct(totals.cache_tokens || 0, totals.prompt_tokens || 0);
    document.querySelector("#kpi-cache-sub").textContent = `缓存 ${fmtCompact(totals.cache_tokens)} tokens`;
    const costKnownAny = (s.accounts || []).some((a) => a.cost_known);
    document.querySelector("#kpi-cost").textContent = costKnownAny || totalTokens === 0 ? `$${formatMoney(totals.cost_usd || 0) ?? "0.00"}` : "—";
    document.querySelector("#kpi-cost-sub").textContent = s.partial_cost ? "部分站点未公布汇率" : "按各站汇率折算";
    document.querySelector("#kpi-rate").textContent = `${Number(s.avg_rpm || 0).toFixed(2)} / ${fmtCompact(s.avg_tpm || 0)}`;
    document.querySelector("#kpi-rate-sub").textContent = "平均 RPM / TPM";

    document.querySelector("#stats-model-count").textContent = `${(s.models || []).length} 个模型 · 总计 ${fmtCompact(totalTokens)}`;

    const distRows = buildStatsRows(s, statsDim);
    renderDonut(distRows, totalTokens);
    renderStatsRows(document.querySelector("#stats-dist-list"), distRows, document.querySelector("#stats-donut"), statsDim === "account");

    const trend = buildTrendLayout(s);
    renderLegend(trend);
    renderBars(s, trend);
    renderStatsRows(document.querySelector("#stats-model-list"), buildStatsRows(s, "model"), document.querySelector("#stats-bars"), false);
  }

  async function loadUsageSummary(forceRefresh = false) {
    const seq = ++statsSeq;
    const epoch = authEpoch;
    const token = sessionToken();
    const metaEl = document.querySelector("#stats-meta");
    const refreshBtn = document.querySelector("#stats-refresh");
    if (metaEl) {
      metaEl.classList.remove("is-warn");
      metaEl.textContent = forceRefresh ? "正在实时刷新跨站用量统计…" : "正在读取用量统计…";
    }
    if (refreshBtn) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = forceRefresh ? "刷新中…" : "加载中…";
    }
    try {
      const path = forceRefresh
        ? `/api/v1/usage/summary/refresh?window=${encodeURIComponent(statsWindow)}`
        : `/api/v1/usage/summary?window=${encodeURIComponent(statsWindow)}`;
      const data = await api(path, { method: forceRefresh ? "POST" : "GET", timeoutMs: API_LONG_TIMEOUT_MS });
      if (seq !== statsSeq || epoch !== authEpoch || token !== sessionToken()) return;
      statsData = data;
      renderUsageSummary();
    } catch (error) {
      if (seq !== statsSeq) return;
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      if (metaEl) {
        metaEl.classList.add("is-warn");
        metaEl.textContent = `用量统计加载失败：${error.message}`;
      }
    } finally {
      if (seq === statsSeq && refreshBtn) {
        refreshBtn.disabled = false;
        refreshBtn.textContent = "刷新统计";
      }
    }
  }

  function sessionToken() { return sessionStorage.getItem(tokenKey) || ""; }

  async function api(path, options = {}) {
    const requestEpoch = authEpoch;
    const requestToken = sessionToken();
    const { timeoutMs = API_DEFAULT_TIMEOUT_MS, signal: externalSignal, ...fetchOptions } = options;
    const headers = new Headers(fetchOptions.headers || {});
    if (fetchOptions.body) headers.set("Content-Type", "application/json");
    if (requestToken) headers.set("Authorization", `Bearer ${requestToken}`);
    const controller = typeof AbortController === "function" && timeoutMs > 0 ? new AbortController() : null;
    let timedOut = false;
    let timerId = null;
    const onExternalAbort = () => controller?.abort();
    if (controller) {
      if (externalSignal) {
        if (externalSignal.aborted) controller.abort();
        else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }
      timerId = window.setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, timeoutMs);
    }
    try {
      const response = await fetch(path, {
        ...fetchOptions,
        headers,
        cache: "no-store",
        signal: controller ? controller.signal : externalSignal,
      });
      const payload = response.status === 204 ? {} : await response.json().catch((error) => {
        // An aborted or incomplete response body must not clear the running accounts.
        if (response.ok || controller?.signal.aborted) throw error;
        return {};
      });
      if (!response.ok) {
        const error = new Error(payload.error || `请求失败 (${response.status})`);
        error.status = response.status;
        error.authEpoch = requestEpoch;
        error.requestToken = requestToken;
        throw error;
      }
      return payload;
    } catch (error) {
      if (timedOut) {
        const timeoutErr = new Error("请求超时，请稍后重试。");
        timeoutErr.isTimeout = true;
        throw timeoutErr;
      }
      throw error;
    } finally {
      if (timerId !== null) window.clearTimeout(timerId);
      if (externalSignal && controller) externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }

  function formatElapsed(startMs) {
    const secs = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
    if (secs < 60) return `${secs}s`;
    const mins = Math.floor(secs / 60);
    return `${mins}m${String(secs % 60).padStart(2, "0")}s`;
  }

  function stopPolling(clearTracking = false) {
    if (pollTimer !== null) {
      window.clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (elapsedTimer !== null) {
      window.clearInterval(elapsedTimer);
      elapsedTimer = null;
    }
    pollEpoch += 1;
    pollInFlight = false;
    accountLoadSequence += 1;
    accountStateEpoch += 1;
    // An old request may still settle. Its ID no longer owns the polling slot.
    pollErrorStreak = 0;
    if (clearTracking) {
      activeRunStarts.clear();
      activeJobIDs.clear();
      finishedRuns.clear();
    }
  }

  function updateRunningIndicators() {
    if (activeRunStarts.size === 0) return;
    for (const [accountId, startMs] of activeRunStarts.entries()) {
      const badge = accountsList.querySelector(`[data-account-status="${accountId}"]`);
      if (badge) badge.textContent = `执行中 ${formatElapsed(startMs)}`;
    }
    if (pollErrorStreak > 0) return;
    const oldestStart = Math.min(...activeRunStarts.values());
    if (activeRunStarts.size === 1) {
      const [onlyId] = activeRunStarts.keys();
      const acc = latestAccounts.find((a) => a.id === onlyId);
      const label = acc ? `「${acc.name}」` : `账号 #${onlyId}`;
      accountsMessage.textContent = `${label} 签到执行中（已耗时 ${formatElapsed(oldestStart)}），页面签到可能需 1–2 分钟，正在自动刷新状态…`;
    } else {
      accountsMessage.textContent = `${activeRunStarts.size} 个账号正在签到中（已耗时 ${formatElapsed(oldestStart)}），状态将自动刷新…`;
    }
  }

  function ensureElapsedTicker() {
    if (activeRunStarts.size === 0) {
      if (elapsedTimer !== null) {
        window.clearInterval(elapsedTimer);
        elapsedTimer = null;
      }
      return;
    }
    updateRunningIndicators();
    if (elapsedTimer === null) {
      elapsedTimer = window.setInterval(updateRunningIndicators, 1000);
    }
  }

  function syncActiveRuns(accounts, jobs = null) {
    const activeAccounts = new Set();
    const jobByAccount = new Map();
    if (Array.isArray(jobs)) {
      for (const job of jobs) {
        if (!job || !job.account_id) continue;
        if (!jobByAccount.has(job.account_id)) jobByAccount.set(job.account_id, job);
      }
    }
    for (const acc of accounts || []) {
      const job = jobByAccount.get(acc.id);
      const jobActive = job && !TERMINAL_JOB_STATUSES.has(job.status);
      const trackedJobID = activeJobIDs.get(acc.id);
      const trackedStillPending = Boolean(
        trackedJobID
        && Array.isArray(jobs)
        && jobs.some((item) => item && item.id === trackedJobID && !TERMINAL_JOB_STATUSES.has(item.status))
      );
      if (acc.status === "running" || jobActive || trackedStillPending) {
        activeAccounts.add(acc.id);
        finishedRuns.delete(acc.id);
        if (!activeRunStarts.has(acc.id)) {
          const startedRaw = job?.started_at || job?.created_at || acc.updated_at;
          const parsed = startedRaw ? Date.parse(startedRaw) : NaN;
          activeRunStarts.set(acc.id, Number.isFinite(parsed) && parsed <= Date.now() ? parsed : Date.now());
        }
        if (job?.id) activeJobIDs.set(acc.id, job.id);
      }
    }
    for (const accountId of [...activeRunStarts.keys()]) {
      if (!activeAccounts.has(accountId)) {
        const trackedJobID = activeJobIDs.get(accountId);
        const job = (trackedJobID && Array.isArray(jobs) && jobs.find((item) => item && item.id === trackedJobID))
          || jobByAccount.get(accountId);
        const acc = (accounts || []).find((item) => item.id === accountId);
        finishedRuns.set(accountId, { accountId, acc, job });
        activeRunStarts.delete(accountId);
        activeJobIDs.delete(accountId);
      }
    }
    if (activeAccounts.size > 0) return { activeCount: activeAccounts.size, completedJobs: [] };
    const completedJobs = [...finishedRuns.values()];
    finishedRuns.clear();
    return { activeCount: 0, completedJobs };
  }

  function formatCompletionSummary(completedJobs) {
    return formatBatchCompletionSummary(completedJobs, (status) => accountStatusMeta(status).label);
  }

  function scheduleRunningPoll(delayMs = POLL_BASE_INTERVAL_MS) {
    if (pollTimer !== null || activeRunStarts.size === 0 || !sessionToken()) return;
    pollTimer = window.setTimeout(() => {
      pollTimer = null;
      void pollRunningCheckins();
    }, delayMs);
  }

  async function pollRunningCheckins() {
    if (pollInFlight || !sessionToken() || activeRunStarts.size === 0) return;
    const requestID = ++pollSequence;
    const epoch = pollEpoch;
    const token = sessionToken();
    const stateEpoch = accountStateEpoch;
    pollInFlight = requestID;
    try {
      const [accountsRes, jobsRes, browserSessions] = await Promise.all([
        api("/api/v1/accounts", { timeoutMs: API_DEFAULT_TIMEOUT_MS }),
        api("/api/v1/jobs", { timeoutMs: API_DEFAULT_TIMEOUT_MS }).catch(() => ({ jobs: null })),
        api("/api/v1/browser/sessions").catch(() => []),
      ]);
      if (epoch !== pollEpoch || token !== sessionToken() || stateEpoch !== accountStateEpoch) return;
      pollErrorStreak = 0;
      if (Array.isArray(browserSessions)) {
        persistentBrowserSessions = new Map(browserSessions.map(session => [Number(session.account_id), session]));
      }
      const accounts = accountsRes.accounts || [];
      const { activeCount, completedJobs } = syncActiveRuns(accounts, jobsRes.jobs);
      renderAccountsList(accounts);
      ensureElapsedTicker();
      if (activeCount > 0) {
        scheduleRunningPoll(POLL_BASE_INTERVAL_MS);
      } else {
        stopPolling(false);
        const summary = formatCompletionSummary(completedJobs);
        if (summary) accountsMessage.textContent = summary;
      }
    } catch (error) {
      if (epoch !== pollEpoch || token !== sessionToken() || stateEpoch !== accountStateEpoch) return;
      if (setAuthError(error)) {
        stopPolling(true);
        return;
      }
      pollErrorStreak += 1;
      const backoff = Math.min(POLL_MAX_BACKOFF_MS, POLL_BASE_INTERVAL_MS * Math.pow(2, Math.min(pollErrorStreak, 3)));
      accountsMessage.textContent = `签到状态刷新暂时失败（${error.message}），${Math.round(backoff / 1000)}s 后自动重试…`;
      scheduleRunningPoll(backoff);
    } finally {
      if (pollInFlight === requestID) {
        pollInFlight = false;
        // A newer optimistic run can invalidate this response while its timer
        // was unable to start because this request was still in flight.
        if (epoch === pollEpoch && sessionToken() && activeRunStarts.size > 0) {
          scheduleRunningPoll(POLL_BASE_INTERVAL_MS);
        }
      }
    }
  }

  function markAccountsRunningOptimistically(accountIds, jobs = []) {
    accountStateEpoch += 1;
    const now = Date.now();
    const jobByAcc = new Map();
    for (const j of jobs || []) {
      if (j && j.account_id) jobByAcc.set(j.account_id, j);
    }
    const idSet = new Set(accountIds);
    for (const id of idSet) {
      if (!activeRunStarts.has(id)) activeRunStarts.set(id, now);
      const job = jobByAcc.get(id);
      if (job?.id) activeJobIDs.set(id, job.id);
    }
    if (latestAccounts.length) {
      const optimistic = latestAccounts.map((acc) => (idSet.has(acc.id) ? { ...acc, status: "running", last_error: "" } : acc));
      renderAccountsList(optimistic);
    }
    ensureElapsedTicker();
    scheduleRunningPoll(1500);
  }

  function setAuthError(error, expectedEpoch = undefined, expectedToken = undefined) {
    if (error.status !== 401) return false;
    const reqEpoch = error.authEpoch !== undefined ? error.authEpoch : expectedEpoch;
    const reqToken = error.requestToken !== undefined ? error.requestToken : expectedToken;
    if (reqEpoch !== undefined && reqEpoch !== authEpoch) return true;
    if (reqToken !== undefined && reqToken !== sessionToken()) return true;
    authEpoch += 1;
    stopPolling(true);
    clearDashboardRefreshTimer();
    sessionStorage.removeItem(tokenKey);
    document.querySelectorAll("dialog[open]:not(#login-dialog)").forEach(node => node.close());
    displayLogin("登录已失效，请重新验证。");
    return true;
  }

  async function refreshHealth() {
    try {
      await api("/api/v1/health");
      document.querySelector("#health-status").classList.remove("is-error");
      document.querySelector("#health-label").textContent = "服务正常";
    } catch {
      document.querySelector("#health-status").classList.add("is-error");
      document.querySelector("#health-label").textContent = "暂不可用";
    }
  }

  function displayLogin(message = "") {
    loginError.textContent = message;
    consoleDialogs.open(dialog);
    logoutButton.hidden = true;
  }

  function button(label, className, onClick) {
    const result = document.createElement("button");
    result.type = "button";
    result.className = className;
    result.textContent = label;
    result.addEventListener("click", () => {
      const pending = onClick();
      if (pending && typeof pending.then === "function" && !document.querySelector("dialog[open]")) {
        result.disabled = true;
        pending.finally(() => { result.disabled = false; });
      }
    });
    return result;
  }

  // Display the server's status verbatim for any unrecognized value.
  const statusLabels = {
    succeeded: ["签到成功", "is-good", "check"], failed: ["签到失败", "is-error", "alert"],
    already_checked_in: ["今日已签", "is-already", "check"],
    waf_cooldown: ["冷却后补签", "is-muted", "clock"],
    challenge_required: ["待人工验证", "is-warn", "alert"], unknown: ["结果待确认", "is-warn", "alert"],
    pending: ["待签到", "is-muted", "clock"], queued: ["排队中", "is-muted", "clock"], running: ["签到中", "", "clock"],
  };
  function accountStatusMeta(rawStatus) {
    const code = String(rawStatus || "pending");
    const [label, cls, icon] = Object.hasOwn(statusLabels, code) ? statusLabels[code] : [code, "is-muted", "clock"];
    return { label, cls, code, icon };
  }
  function statusBadge(value) {
    const { label, cls: style, code, icon } = accountStatusMeta(value);
    const badge = el("span", label, `account-status ${style}`);
    const mark = svgNode("svg", { class: "icon", "aria-hidden": true });
    mark.append(svgNode("use", { href: "#icon-" + icon }));
    badge.title = code;
    badge.prepend(mark);
    return badge;
  }

  function formatLogQuota(value, account) {
    if (value === undefined || value === null || !Number.isFinite(Number(value))) return null;
    const num = Number(value);
    if (account?.site_type === "sub2api") {
      const formatted = formatMoneyRatio(num, 1e6);
      return formatted === null ? null : `$${formatted}`;
    }
    const perUnit = Number(account?.profile?.metadata?.quota_per_unit || 0);
    if (perUnit > 0) {
      const formatted = formatMoneyRatio(num, perUnit);
      return formatted === null ? null : `$${formatted}`;
    }
    const formatted = formatMoney(num);
    return formatted === null ? null : `${formatted} quota`;
  }

  async function openBrowserTakeover(account) {
    const takeoverDialog = document.querySelector("#browser-takeover-dialog");
    const frame = document.querySelector("#browser-takeover-frame");
    const status = document.querySelector("#browser-takeover-status");
    if (activeBrowserTakeover) closeBrowserTakeover(activeBrowserTakeover);
    lastBrowserTakeoverAccount = account;
    const state = {
      account,
      socket: null,
      socketAbort: null,
      abort: new AbortController(),
      lastMoveAt: 0,
      pointerId: null,
      pointerDown: false,
      lastPointerPoint: null,
      pendingDragPoint: null,
      pendingMoveHandle: null,
      pendingMoveKind: "",
      suppressClick: false,
      suppressClickTimer: null,
      imageURL: "",
      pendingRevoke: null,
      authenticated: false,
      connecting: false,
      connectionSequence: 0,
    };
    const DRAG_MOVE_INTERVAL_MS = 16;
    const HOVER_MOVE_INTERVAL_MS = 70;
    const clearSuppressClickTimer = () => {
      if (state.suppressClickTimer !== null && typeof clearTimeout === "function") {
        clearTimeout(state.suppressClickTimer);
      }
      state.suppressClickTimer = null;
    };
    const scheduleSuppressClickReset = () => {
      clearSuppressClickTimer();
      if (typeof setTimeout === "function") {
        state.suppressClickTimer = setTimeout(() => {
          state.suppressClickTimer = null;
          state.suppressClick = false;
        }, 0);
      }
    };
    const cancelPendingMove = () => {
      if (state.pendingMoveHandle !== null) {
        if (state.pendingMoveKind === "raf" && typeof cancelAnimationFrame === "function") {
          cancelAnimationFrame(state.pendingMoveHandle);
        } else if (state.pendingMoveKind === "timeout" && typeof clearTimeout === "function") {
          clearTimeout(state.pendingMoveHandle);
        }
      }
      state.pendingMoveHandle = null;
      state.pendingMoveKind = "";
    };
    const flushPendingRevoke = () => {
      if (state.pendingRevoke) {
        const revoke = state.pendingRevoke;
        state.pendingRevoke = null;
        revoke();
      }
    };
    state.cleanupTimers = () => {
      clearSuppressClickTimer();
      cancelPendingMove();
      flushPendingRevoke();
    };
    activeBrowserTakeover = state;
    frame.setAttribute("draggable", "false");
    frame.style.userSelect = "none";
    frame.style.webkitUserDrag = "none";
    consoleDialogs.open(takeoverDialog);
    frame.removeAttribute("src");
    const connect = async () => {
      if (activeBrowserTakeover !== state || state.abort.signal.aborted || state.connecting) return;
      if (state.socket && state.socket.readyState !== WebSocket.CLOSED) return;
      state.connecting = true;
      const sequence = ++state.connectionSequence;
      const sessionBeforeConnect = typeof persistentBrowserSessions !== "undefined" ? persistentBrowserSessions.get(Number(account.id)) : null;
      const isDormantLaunch = Boolean(sessionBeforeConnect && !(sessionBeforeConnect.resident && sessionBeforeConnect.alive));
      status.textContent = isDormantLaunch ? "正在按需启动账号浏览器并申请接管票据…" : "正在申请一次性接管票据…";
      try {
        const response = await api(`/api/v1/browser/sessions/${account.id}/ticket`, { method: "POST", timeoutMs: 65000 });
        if (activeBrowserTakeover !== state || state.abort.signal.aborted || sequence !== state.connectionSequence) return;
        if (!response?.ticket) throw new Error("未收到接管票据");
        const streamURL = new URL(`/api/v1/browser/sessions/${account.id}/stream`, window.location.href);
        streamURL.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        streamURL.searchParams.set("ticket", response.ticket);
        const socket = new WebSocket(streamURL);
        const socketAbort = new AbortController();
        state.socket = socket;
        state.socketAbort = socketAbort;
        socket.binaryType = "blob";
        status.textContent = "正在连接账号浏览器…";
        socket.addEventListener("open", () => {
          state.connecting = false;
          status.textContent = "已连接；请在页面中完成登录或验证。";
          frame.focus();
        }, { signal: socketAbort.signal });
        socket.addEventListener("message", event => {
          if (activeBrowserTakeover !== state || state.socket !== socket) return;
          if (typeof event.data !== "string") {
            const nextURL = URL.createObjectURL(event.data);
            const prevURL = state.imageURL;
            state.imageURL = nextURL;
            if (prevURL) {
              flushPendingRevoke();
              let revoked = false;
              const done = () => {
                if (revoked) return;
                revoked = true;
                if (state.pendingRevoke === done) state.pendingRevoke = null;
                URL.revokeObjectURL(prevURL);
              };
              state.pendingRevoke = done;
              frame.addEventListener("load", done, { once: true, signal: socketAbort.signal });
              frame.addEventListener("error", done, { once: true, signal: socketAbort.signal });
            }
            frame.src = nextURL;
            return;
          }
          let message;
          try { message = JSON.parse(event.data); } catch { return; }
          if (message.type === "authenticated") {
            state.authenticated = true;
            status.textContent = "登录/验证已清除，正在恢复签到…";
            closeBrowserTakeover(state);
            takeoverDialog.close();
            void (async () => {
              try {
                await loadAccounts();
                await runCheckin(account.id);
              } catch (error) {
                accountsMessage.textContent = error.message || "恢复签到失败";
              }
            })();
          } else if (message.type === "input_error" || message.type === "stream_error") {
            status.textContent = message.message || "接管连接异常";
          }
        }, { signal: socketAbort.signal });
        socket.addEventListener("error", () => {
          if (activeBrowserTakeover === state && state.socket === socket) status.textContent = "接管连接失败；可重新连接。";
        }, { signal: socketAbort.signal });
        socket.addEventListener("close", () => {
          socketAbort.abort();
          if (state.socket === socket) {
            releasePointer();
            flushPendingRevoke();
            state.socket = null;
            state.socketAbort = null;
            state.connecting = false;
            if (state.imageURL) URL.revokeObjectURL(state.imageURL);
            state.imageURL = "";
            frame.removeAttribute("src");
            if (!state.authenticated && takeoverDialog.open) status.textContent = "接管已断开；浏览器会话仍保留，可重新连接。";
          }
        }, { signal: socketAbort.signal });
      } catch (error) {
        if (activeBrowserTakeover === state && sequence === state.connectionSequence) {
          status.textContent = `无法接管：${error.message}`;
        }
      } finally {
        if (sequence === state.connectionSequence) state.connecting = false;
      }
    };
    state.connect = connect;
    status.textContent = "正在连接账号浏览器…";
    const send = message => { if (state.socket?.readyState === WebSocket.OPEN) state.socket.send(JSON.stringify(message)); };
    const point = (event, { clamp = false } = {}) => {
      const rect = frame.getBoundingClientRect();
      if (!rect.width || !rect.height) return null;
      const srcW = frame.naturalWidth || 1280;
      const srcH = frame.naturalHeight || 900;
      const imgRatio = srcW / srcH;
      const boxRatio = rect.width / rect.height;
      let renderedW = rect.width;
      let renderedH = rect.height;
      let offsetX = 0;
      let offsetY = 0;
      if (boxRatio > imgRatio) {
        renderedH = rect.height;
        renderedW = renderedH * imgRatio;
        offsetX = (rect.width - renderedW) / 2;
      } else if (boxRatio < imgRatio) {
        renderedW = rect.width;
        renderedH = renderedW / imgRatio;
        offsetY = (rect.height - renderedH) / 2;
      }
      if (!renderedW || !renderedH) return null;
      const relX = event.clientX - (rect.left + offsetX);
      const relY = event.clientY - (rect.top + offsetY);
      if (!clamp && (relX < 0 || relX > renderedW || relY < 0 || relY > renderedH)) return null;
      const clampedX = Math.max(0, Math.min(renderedW, relX));
      const clampedY = Math.max(0, Math.min(renderedH, relY));
      return {
        x: Math.max(0, Math.min(srcW, (clampedX * srcW) / renderedW)),
        y: Math.max(0, Math.min(srcH, (clampedY * srcH) / renderedH)),
      };
    };
    const flushPendingMove = () => {
      state.pendingMoveHandle = null;
      state.pendingMoveKind = "";
      if (!state.pointerDown || !state.pendingDragPoint) return;
      const pending = state.pendingDragPoint;
      state.pendingDragPoint = null;
      state.lastMoveAt = performance.now();
      send({ type: "move", ...pending });
    };
    const schedulePendingMove = () => {
      if (state.pendingMoveHandle !== null) return;
      if (typeof requestAnimationFrame === "function") {
        state.pendingMoveKind = "raf";
        state.pendingMoveHandle = requestAnimationFrame(flushPendingMove);
      } else if (typeof setTimeout === "function") {
        state.pendingMoveKind = "timeout";
        state.pendingMoveHandle = setTimeout(flushPendingMove, DRAG_MOVE_INTERVAL_MS);
      }
    };
    const releasePointer = event => {
      if (!state.pointerDown || (event?.pointerId !== undefined && event.pointerId !== state.pointerId)) return;
      cancelPendingMove();
      const pending = state.pendingDragPoint;
      state.pendingDragPoint = null;
      const at = event && Number.isFinite(event.clientX) ? point(event, { clamp: true }) : (pending || state.lastPointerPoint);
      if (pending) {
        const finalMove = at && event?.type !== "pointercancel" && event?.type !== "lostpointercapture" ? at : pending;
        send({ type: "move", ...finalMove });
      }
      if (at) send({ type: "mouse_up", ...at });
      if (!event || event.type === "pointercancel" || event.type === "lostpointercapture") {
        clearSuppressClickTimer();
        state.suppressClick = false;
      } else {
        scheduleSuppressClickReset();
      }
      const pointerId = state.pointerId;
      state.pointerDown = false;
      state.pointerId = null;
      state.lastPointerPoint = at || state.lastPointerPoint;
      if (event?.type !== "lostpointercapture" && pointerId !== null && pointerId !== undefined && frame.hasPointerCapture?.(pointerId)) {
        try {
          frame.releasePointerCapture(pointerId);
        } catch {}
      }
    };
    frame.addEventListener("dragstart", event => {
      event.preventDefault?.();
    }, { signal: state.abort.signal });
    frame.addEventListener("click", event => {
      if (state.suppressClick) {
        clearSuppressClickTimer();
        state.suppressClick = false;
        event.preventDefault?.();
        return;
      }
      const at = point(event, { clamp: false });
      if (at) send({ type: "click", ...at });
    }, { signal: state.abort.signal });
    frame.addEventListener("pointerdown", event => {
      if (event.button !== undefined && event.button !== 0) return;
      const at = point(event, { clamp: false });
      if (!at) return;
      if (state.pointerDown) releasePointer();
      clearSuppressClickTimer();
      cancelPendingMove();
      state.pointerDown = true;
      state.pointerId = event.pointerId;
      state.lastPointerPoint = at;
      state.pendingDragPoint = null;
      state.lastMoveAt = 0;
      state.suppressClick = true;
      try {
        frame.setPointerCapture?.(event.pointerId);
      } catch {}
      try {
        frame.focus?.({ preventScroll: true });
      } catch {
        frame.focus?.();
      }
      send({ type: "mouse_down", ...at });
      event.preventDefault?.();
    }, { signal: state.abort.signal });
    frame.addEventListener("pointermove", event => {
      if (state.pointerDown) {
        if (event.pointerId !== undefined && event.pointerId !== state.pointerId) return;
        if (event.pointerType === "mouse" && event.buttons === 0) {
          releasePointer(event);
          return;
        }
        const at = point(event, { clamp: true });
        if (!at) return;
        state.lastPointerPoint = at;
        const now = performance.now();
        if (now - state.lastMoveAt < DRAG_MOVE_INTERVAL_MS) {
          state.pendingDragPoint = at;
          schedulePendingMove();
          return;
        }
        cancelPendingMove();
        state.pendingDragPoint = null;
        state.lastMoveAt = now;
        send({ type: "move", ...at });
        return;
      }
      const now = performance.now();
      if (now - state.lastMoveAt < HOVER_MOVE_INTERVAL_MS) return;
      const at = point(event, { clamp: false });
      if (!at) return;
      state.lastMoveAt = now;
      send({ type: "move", ...at });
    }, { signal: state.abort.signal });
    frame.addEventListener("pointerup", releasePointer, { signal: state.abort.signal });
    frame.addEventListener("pointercancel", releasePointer, { signal: state.abort.signal });
    frame.addEventListener("lostpointercapture", releasePointer, { signal: state.abort.signal });
    frame.addEventListener("wheel", event => { event.preventDefault(); send({ type: "wheel", delta_x: Math.max(-1200, Math.min(1200, event.deltaX)), delta_y: Math.max(-1200, Math.min(1200, event.deltaY)) }); }, { passive: false, signal: state.abort.signal });
    frame.addEventListener("keydown", event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "v") {
        event.preventDefault();
        Promise.resolve().then(() => navigator.clipboard?.readText()).then(text => {
          if (text && activeBrowserTakeover === state) send({ type: "text", text: text.slice(0, 2048) });
        }).catch(() => { if (activeBrowserTakeover === state) status.textContent = "剪贴板读取被浏览器拒绝；可直接在页面中输入。"; });
        return;
      }
      if (event.key === "Control" || event.key === "Meta" || event.key === "Alt" || event.key === "Shift") return;
      if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) send({ type: "text", text: event.key });
      else send({ type: "key", key: event.key, modifiers: (event.altKey ? 1 : 0) | (event.ctrlKey ? 2 : 0) | (event.metaKey ? 4 : 0) | (event.shiftKey ? 8 : 0) });
      event.preventDefault();
    }, { signal: state.abort.signal });
    frame.addEventListener("paste", event => {
      const text = event.clipboardData?.getData("text/plain");
      if (text) { event.preventDefault(); send({ type: "text", text: text.slice(0, 2048) }); }
    }, { signal: state.abort.signal });
    void connect();
  }

  let lastBrowserTakeoverAccount = null;
  function closeBrowserTakeover(state, preserveAccount = false) {
    if (!state) return;
    state.cleanupTimers?.();
    if (state.pointerDown) {
      const frame = document.querySelector("#browser-takeover-frame");
      const releasePoint = state.pendingDragPoint || state.lastPointerPoint;
      if (releasePoint) state.socket?.readyState === WebSocket.OPEN && state.socket.send(JSON.stringify({ type: "mouse_up", ...releasePoint }));
      const pointerId = state.pointerId;
      state.pointerDown = false;
      state.pointerId = null;
      state.lastPointerPoint = null;
      state.pendingDragPoint = null;
      if (pointerId !== null && pointerId !== undefined && frame.hasPointerCapture?.(pointerId)) {
        try {
          frame.releasePointerCapture(pointerId);
        } catch {}
      }
    }
    state.abort.abort();
    state.socketAbort?.abort();
    const socket = state.socket;
    state.socket = null;
    state.socketAbort = null;
    if (socket && socket.readyState !== WebSocket.CLOSED) socket.close();
    if (state.imageURL) URL.revokeObjectURL(state.imageURL);
    state.imageURL = "";
    document.querySelector("#browser-takeover-frame").removeAttribute("src");
    if (activeBrowserTakeover === state) activeBrowserTakeover = null;
    if (!preserveAccount) lastBrowserTakeoverAccount = null;
  }

  document.querySelector("#browser-takeover-dialog").addEventListener("close", () => {
    closeBrowserTakeover(activeBrowserTakeover);
  });
  document.querySelector("#browser-takeover-reconnect").addEventListener("click", () => {
    if (activeBrowserTakeover?.connect) void activeBrowserTakeover.connect();
    else if (lastBrowserTakeoverAccount) void openBrowserTakeover(lastBrowserTakeoverAccount);
  });
  document.querySelector("#browser-takeover-clear").addEventListener("click", () => {
    closeBrowserTakeover(activeBrowserTakeover, true);
    document.querySelector("#browser-takeover-status").textContent = "画面已清除，接管连接已停止；可重新连接。";
  });
  document.querySelector("#browser-takeover-stop").addEventListener("click", () => {
    closeBrowserTakeover(activeBrowserTakeover);
    document.querySelector("#browser-takeover-dialog").close();
  });

  function renderAccount(account) {
    const card = document.createElement("article");
    card.className = "account-card account-card--split";
    card.id = "account-" + account.id;
    card.tabIndex = -1;
    card.dataset.filter = ["failed", "challenge_required", "unknown"].includes(account.status) ? "attention"
      : ["succeeded", "already_checked_in"].includes(account.status) ? "success" : "other";

    const main = document.createElement("div");
    main.className = "account-main";

    const header = document.createElement("div");
    header.className = "account-card-heading";
    const title = document.createElement("div");
    title.className = "account-title-group";
    const name = document.createElement("h3");
    name.textContent = account.name;
    const siteLink = renderSiteLink(account.base_url);
    const subtitle = document.createElement("p");
    subtitle.className = "account-subtitle";
    const auth = { token: "访问令牌", password: "账号密码", cookie: "Cookie", oauth: "OAuth" };
    const modes = { api: "接口签到", login: "登录即签到", browser_action: "页面签到" };
    subtitle.textContent = [account.site_type.toUpperCase(), auth[account.auth_mode] || account.auth_mode,
      modes[account.checkin_mode] || account.checkin_mode, account.proxy_name ? "代理 " + account.proxy_name : "直连",
      account.enabled === false && "已停用自动签到"].filter(Boolean).join(" · ");
    const isRunning = account.status === "running" || activeRunStarts.has(account.id);
    const status = statusBadge(isRunning ? "running" : account.status);
    status.dataset.accountStatus = String(account.id);
    if (isRunning) status.textContent = `执行中 ${formatElapsed(activeRunStarts.get(account.id) || Date.now())}`;
    title.append(name, status);
    header.append(title, siteLink);
    main.append(header);

    const facts = document.createElement("dl");
    facts.className = "account-facts";
    const showAttempt = Boolean(
      account.last_attempt_at
      && !["succeeded", "already_checked_in"].includes(account.status)
    );
    facts.classList.toggle("has-attempt", showAttempt);
    const user = account.profile ? (account.profile.username || account.profile.email || "用户信息未知") : "尚未刷新";
    const balance = formatAccountBalance(account.profile, account.site_type);
    const checkin = account.last_checkin_at ? fmtDateTime(account.last_checkin_at) : "尚无记录";
    const subscription = account.profile?.metadata || {};
    const allowanceQuota = formatMoney(subscription.subscription_quota);
    const allowanceUsed = formatMoney(subscription.subscription_used_quota ?? 0);
    const allowance = allowanceQuota !== null ? `　·　订阅每日额度 ${allowanceQuota} USD（已用 ${allowanceUsed ?? "0.00"}）${subscription.subscription_expires_at ? `，到期 ${subscription.subscription_expires_at}` : ""}` : "";
    for (const [label, value] of [["余额", balance], ["最近签到", checkin], ["站点用户", user]]) {
      const fact = el("div");
      fact.append(el("dt", label), el("dd", value));
      facts.append(fact);
    }
    if (showAttempt) {
      const attempt = el("div");
      attempt.append(el("dt", "最近尝试"), el("dd", fmtDateTime(account.last_attempt_at)));
      facts.append(attempt);
    }
    main.append(subtitle, facts);
    if (allowance) main.append(el("p", allowance.trim().slice(1).trim(), "account-subtitle"));

    if (account.last_error) {
      const error = document.createElement("p");
      error.className = "account-error";
      error.textContent = account.last_error;
      main.append(error);
    }

    main.append(renderAccountHealth(account));
    const actions = document.createElement("div");
    actions.className = "account-actions account-actions--grid";
    actions.setAttribute("role", "group");
    actions.setAttribute("aria-label", `${account.name} 操作`);
    const checkinBtn = button(isRunning ? "签到中…" : "立即签到", "button button-primary account-action-primary", () => runCheckin(account.id));
    if (isRunning) checkinBtn.disabled = true;
    const persistentSession = persistentBrowserSessions.get(Number(account.id));
    const takeoverAction = typeof describeTakeoverAction === "function"
      ? describeTakeoverAction(account, persistentSession, isRunning)
      : (persistentSession?.resident && persistentSession.alive && !persistentSession.active && (persistentSession.login_required || persistentSession.challenge)
        ? { mode: "live", label: "人工登录接管", title: "当前常驻浏览器等待人工登录或验证" }
        : null);
    if (takeoverAction) {
      const takeoverBtn = button(takeoverAction.label, "button button-quiet button-soft", () => openBrowserTakeover(account));
      takeoverBtn.title = takeoverAction.title;
      takeoverBtn.dataset.takeoverMode = takeoverAction.mode;
      actions.append(takeoverBtn);
    }
    actions.append(
      checkinBtn,
      button("刷新数据", "button button-quiet", () => refreshAccount(account.id)),
      button("签到历史", "button button-quiet", () => showLogs(account)),
      button("编辑", "button button-quiet", () => editAccount(account)),
      button("删除", "button button-quiet danger-button", () => deleteAccount(account)),
    );
    actions.querySelectorAll("button").forEach((action, index) => {
      action.dataset.focusKey = `account-${account.id}-${index}`;
    });
    card.append(main, actions);
    return card;
  }

  const filters = document.querySelector(".account-filters");
  function filterAccounts(filter) {
    const cards = Array.from(accountsList.querySelectorAll(".account-card"));
    filters.hidden = cards.length === 0;
    if (!cards.some(card => card.dataset.filter === filter)) filter = "all";
    for (const card of cards) card.hidden = filter !== "all" && card.dataset.filter !== filter;
    for (const button of filters.querySelectorAll("button")) {
      const key = button.dataset.filter;
      const count = key === "all" ? cards.length : cards.filter(card => card.dataset.filter === key).length;
      button.querySelector("strong").textContent = count;
      button.disabled = !count;
      button.setAttribute("aria-pressed", String(filter === key));
    }
  }
  filters.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (button) filterAccounts(button.dataset.filter);
  });

  function renderAccountsList(accounts) {
    latestAccounts = Array.isArray(accounts) ? accounts : [];
    renderCheckinOverview(latestAccounts);
    const restore = consoleDialogs.rememberListFocus(accountsList, document.querySelector("#add-account"));
    accountsList.replaceChildren();
    if (!latestAccounts.length) {
      const empty = document.createElement("p");
      empty.className = "empty-state";
      empty.textContent = "还没有账号，添加一个 NewAPI 或 Sub2API 账号开始使用。";
      accountsList.append(empty);
    } else {
      for (const account of latestAccounts) accountsList.append(renderAccount(account));
    }
    filterAccounts(filters.querySelector("[aria-pressed=true]")?.dataset.filter || "all");
    restore();
  }

  function renderCheckinOverview(accounts) {
    const today = new Date().toDateString();
    const done = accounts.filter((a) => a.last_checkin_at && new Date(a.last_checkin_at).toDateString() === today).length;
    document.querySelector("#checkin-total").textContent = String(accounts.length);
    document.querySelector("#checkin-done").textContent = String(done);
    document.querySelector("#checkin-attention").textContent = String(accounts.filter((a) => ["failed", "challenge_required"].includes(a.status)).length);
    document.querySelector("#checkin-overview-meta").textContent = `更新于 ${new Date().toLocaleTimeString()}`;
  }

  async function loadAccounts() {
    const requestID = ++accountLoadSequence;
    const epoch = authEpoch;
    const token = sessionToken();
    const stateEpoch = accountStateEpoch;
    try {
      const [result, proxyResult, jobsResult, browserSessions] = await Promise.all([
        api("/api/v1/accounts"),
        api("/api/v1/proxies"),
        api("/api/v1/jobs").catch(() => ({ jobs: null })),
        api("/api/v1/browser/sessions").catch(() => []),
      ]);
      if (requestID !== accountLoadSequence || epoch !== authEpoch || token !== sessionToken() || stateEpoch !== accountStateEpoch) return;
      proxies = proxyResult.proxies || [];
      persistentBrowserSessions = new Map((Array.isArray(browserSessions) ? browserSessions : []).map(session => [Number(session.account_id), session]));
      const accounts = result.accounts || [];
      const { activeCount } = syncActiveRuns(accounts, jobsResult.jobs);
      renderAccountsList(accounts);
      ensureElapsedTicker();
      if (activeCount > 0) {
        scheduleRunningPoll(POLL_BASE_INTERVAL_MS);
      } else {
        stopPolling(false);
      }
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (requestID !== accountLoadSequence || epoch !== authEpoch || token !== sessionToken() || stateEpoch !== accountStateEpoch) return;
      accountsMessage.textContent = error.message;
      if (!accountsList.querySelector("article")) accountsList.replaceChildren(el("p", "读取账号失败，请刷新页面重试。", "empty-state"));
    }
  }

  async function loadDashboard() {
    const epoch = authEpoch;
    const token = sessionToken();
    try {
      const [settings, system, preferences, evidencePreferences] = await Promise.all([api("/api/v1/settings"), api("/api/v1/system/info"), api("/api/v1/preferences"), api("/api/v1/evidence-preferences")]);
      if (epoch !== authEpoch || token !== sessionToken()) return;
      schedule = settings;
      if (system?.account_capabilities?.sites) {
        accountCapabilities = system.account_capabilities;
      }
      refreshIntervalSeconds = applyRefreshIntervalControl(Number(preferences.auto_refresh_seconds || 0));
      resetDashboardRefreshTimer();
      const auditToggle = document.querySelector("#retain-audit-screenshots");
      auditToggle.checked = Boolean(evidencePreferences.retain_redacted_screenshots);
      document.querySelector("#audit-setting-status").textContent = auditToggle.checked ? "已启用，后续仅保留脱敏成功的截图" : "已关闭，不保存新截图";
      settingsForm.elements.checkin_at.value = settings.checkin_at;
      settingsForm.elements.jitter_minutes.value = settings.jitter_minutes;
      settingsForm.elements.timezone.value = settings.timezone;
      document.querySelector("#version").textContent = system.version || "dev";
      document.querySelector("#providers").textContent = system.providers?.length ? system.providers.join(" · ") : "暂无注册";
      document.querySelector("#browser-status").textContent = system.browser?.status || "未知";
      const retention = document.querySelector("#trace-retention");
      if (retention) {
        const days = system.evidence?.challenge_trace_retention_days;
        const rows = system.evidence?.challenge_trace_max_rows;
        retention.textContent = days && rows ? `每天清理，保留 ${days} 天内最新 ${rows} 条记录（所有账号合计）` : "暂无保留策略信息";
      }
      const engineInfo = system.browser_engine || system.browser || {};
      const engineEl = document.querySelector("#browser-engine-status");
      if (engineEl) {
        if (engineInfo.available) {
          engineEl.textContent = engineInfo.status || `${engineInfo.engine || "go-rod-cdp"} · Chromium 已就绪`;
        } else {
          engineEl.textContent = engineInfo.status || "go-rod CDP 不可用（未检测到 Chromium）";
        }
      }
      if (dialog.open) dialog.close();
      logoutButton.hidden = false;
      await loadAccounts();
      void loadUsageSummary(false);
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      settingsMessage.textContent = error.message;
    }
  }

  function applyRefreshIntervalControl(seconds) {
    const select = document.querySelector("#dashboard-refresh-interval");
    const value = dashboardRefreshIntervals.includes(seconds) ? seconds : 0;
    select.value = String(value);
    return value;
  }
  function resetDashboardRefreshTimer() {
    clearDashboardRefreshTimer();
    if (refreshIntervalSeconds > 0 && sessionToken()) {
      dashboardRefreshTimer = window.setInterval(async () => {
        if (dashboardRefreshInFlight || !sessionToken() || document.hidden) return;
        dashboardRefreshInFlight = true;
        try { await Promise.all([loadUsageSummary(false), loadAccounts()]); } finally { dashboardRefreshInFlight = false; }
      }, refreshIntervalSeconds * 1000);
    }
  }
  function clearDashboardRefreshTimer() {
    if (dashboardRefreshTimer !== null) window.clearInterval(dashboardRefreshTimer);
    dashboardRefreshTimer = null;
  }
  async function saveDashboardPreferences(patch) {
    return api("/api/v1/preferences", { method: "PUT", body: JSON.stringify({ auto_refresh_seconds: refreshIntervalSeconds, ...patch }) });
  }
  async function saveEvidencePreferences(patch) {
    return api("/api/v1/evidence-preferences", { method: "PUT", body: JSON.stringify({ retain_redacted_screenshots: document.querySelector("#retain-audit-screenshots").checked, ...patch }) });
  }

  const secretBasePlaceholders = {
    access_token: "",
    refresh_token: "",
    username: "",
    password: "",
    totp_secret: "",
    cookie: "",
    refresh_cookie: "",
    oauth_username: "不填 Cookie 时必填",
    oauth_password: "",
    oauth_totp_secret: "",
    oauth_cookie: "",
  };

  function collectAccountFormFields() {
    const f = accountForm.elements;
    return {
      name: f.name.value,
      site_type: f.site_type.value,
      base_url: f.base_url.value,
      enabled: f.enabled.checked,
      auth_mode: f.auth_mode.value,
      checkin_mode: f.checkin_mode.value,
      checkin_at: f.checkin_at.value,
      jitter_minutes: f.jitter_minutes.value,
      timezone: f.timezone.value,
      proxy_id: f.proxy_id.value,
      user_id: f.user_id.value,
      oauth_provider: f.oauth_provider.value,
      access_token: f.access_token.value,
      refresh_token: f.refresh_token.value,
      username: f.username.value,
      password: f.password.value,
      totp_secret: f.totp_secret.value,
      cookie: f.cookie.value,
      refresh_cookie: f.refresh_cookie.value,
      oauth_username: f.oauth_username.value,
      oauth_password: f.oauth_password.value,
      oauth_totp_secret: f.oauth_totp_secret.value,
      oauth_cookie: f.oauth_cookie.value,
      checkin_api_path: f.checkin_api_path.value,
      checkin_page_path: f.checkin_page_path.value,
      verification_auto_verify: f.verification_auto_verify.checked,
      verification_response_url: f.verification_response_url.value,
      verification_response_success_key: f.verification_response_success_key.value,
      verification_success_selector: f.verification_success_selector.value,
      verification_already_selector: f.verification_already_selector.value,
      verification_challenge_selector: f.verification_challenge_selector.value,
      verification_challenge_success_selector: f.verification_challenge_success_selector.value,
      verification_challenge_token_selector: f.verification_challenge_token_selector.value,
      spa_local_token_key: f.spa_local_token_key.value,
      spa_session_token_key: f.spa_session_token_key.value,
      spa_user_id_key: f.spa_user_id_key.value,
      spa_user_json_key: f.spa_user_json_key.value,
      login_username_selector: f.login_username_selector.value,
      login_password_selector: f.login_password_selector.value,
      login_otp_selector: f.login_otp_selector.value,
      login_submit_selector: f.login_submit_selector.value,
    };
  }

  function syncCheckInModeOptions() {
    const f = accountForm.elements;
    const siteType = f.site_type.value;
    const authMode = f.auth_mode.value;
    const allowed = AccountEditor.allowedCheckInModes(accountCapabilities, siteType, authMode);
    for (const option of Array.from(f.checkin_mode.options || [])) {
      option.disabled = !allowed.includes(option.value);
    }
    const resolved = AccountEditor.resolveCheckInMode(accountCapabilities, siteType, authMode, f.checkin_mode.value);
    if (f.checkin_mode.value !== resolved) {
      f.checkin_mode.value = resolved;
    }
  }

  let lastProbeResult = null;
  let userModifiedFields = new Set();
  const SPA_KEY_FIELDS = [
    "spa_local_token_key",
    "spa_session_token_key",
    "spa_user_id_key",
    "spa_user_json_key",
  ];

  function updateScheduleSummary() {
    const summaryEl = document.querySelector("#account-schedule-summary");
    if (!summaryEl) return;
    const f = accountForm.elements;
    summaryEl.textContent = AccountEditor.formatScheduleSummary({
      checkin_at: f.checkin_at?.value,
      jitter_minutes: f.jitter_minutes?.value,
      timezone: f.timezone?.value,
    }, schedule);
  }

  function maybeSuggestAccountName() {
    const f = accountForm.elements;
    if (!f.name || !f.base_url) return;
    const current = String(f.name.value || "").trim();
    if (current && f.name.dataset.autoSuggested !== "true") return;
    const suggested = AccountEditor.suggestAccountName(f.base_url.value);
    if (!suggested) return;
    f.name.value = suggested;
    f.name.dataset.autoSuggested = "true";
    consoleDialogs.clearError(f.name);
  }

  function clearFieldWarning(input) {
    const field = input?.closest?.(".field");
    if (!field) return;
    field.querySelectorAll?.(".field-warning")?.forEach((el) => el.remove?.());
  }

  function setFieldWarning(input, message) {
    clearFieldWarning(input);
    const field = input?.closest?.(".field");
    if (!field || !message) return;
    const warn = document.createElement("small");
    warn.className = "field-warning";
    warn.textContent = message;
    field.append(warn);
  }

  function renderAuthModeGuidance() {
    const hint = document.querySelector("#auth-mode-hint");
    if (!hint) return;
    const f = accountForm.elements;
    hint.textContent = AccountEditor.authModeGuidance(f.site_type.value, f.auth_mode.value, lastProbeResult);
  }

  function renderPagePathPresets() {
    const container = document.querySelector("#page-path-presets");
    if (!container) return;
    const f = accountForm.elements;
    const siteType = f.site_type.value;
    const currentValue = String(f.checkin_page_path?.value || "").trim();
    const presets = AccountEditor.pagePathPresets(accountCapabilities, siteType, lastProbeResult);
    container.replaceChildren();
    for (const preset of presets) {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "path-preset-chip";
      chip.dataset.path = preset;
      chip.textContent = preset;
      const active = currentValue === preset;
      chip.classList.toggle("is-active", active);
      chip.setAttribute("aria-pressed", String(active));
      chip.addEventListener("click", () => {
        if (!f.checkin_page_path) return;
        f.checkin_page_path.value = preset;
        f.checkin_page_path.dataset.autoDefault = "false";
        clearFieldWarning(f.checkin_page_path);
        consoleDialogs.clearError(f.checkin_page_path);
        renderPagePathPresets();
      });
      container.append(chip);
    }
  }

  function renderBuiltinAPIPaths() {
    const box = document.querySelector("#builtin-api-paths-hint");
    if (!box) return;
    const f = accountForm.elements;
    const siteType = f.site_type.value;
    const checkInMode = f.checkin_mode.value;
    const show = siteType === "sub2api" && checkInMode === "api";
    box.hidden = !show;
    if (!show) return;
    const paths = AccountEditor.builtinAPIPaths(accountCapabilities, siteType, lastProbeResult);
    const list = document.createElement("div");
    list.className = "builtin-paths-list";
    for (const p of paths) {
      const tag = document.createElement("code");
      tag.className = "builtin-path-tag";
      tag.textContent = p;
      list.append(tag);
    }
    const note = document.createElement("span");
    note.textContent = "留空即自动依次尝试以上内置路径，仅定制接口才需填写。";
    box.replaceChildren(list, note);
  }

  function renderProbeRecommendations() {
    const badge = document.querySelector("#site-type-badge");
    const reprobeAutoBtn = document.querySelector("#probe-site-auto");
    const card = document.querySelector("#probe-recommendations");
    const tagsEl = document.querySelector("#probe-rec-summary");
    const notesEl = document.querySelector("#probe-rec-notes");
    const f = accountForm.elements;

    if (reprobeAutoBtn) {
      reprobeAutoBtn.hidden = !(editingAccount || userModifiedFields.has("site_type"));
    }
    if (!lastProbeResult) {
      if (badge) { badge.hidden = true; badge.textContent = ""; }
      if (card) card.hidden = true;
      return;
    }
    const siteLabel = lastProbeResult.site_type === "sub2api" ? "Sub2API" : "NewAPI";
    const caps = lastProbeResult.capabilities || {};
    const rec = lastProbeResult.recommendations || {};
    if (badge) {
      if (lastProbeResult.detected_auto && f.site_type.value === lastProbeResult.site_type) {
        badge.textContent = caps.legacy ? `已自动识别为 ${siteLabel} (legacy)` : `已自动识别为 ${siteLabel}`;
        badge.hidden = false;
      } else {
        badge.hidden = true;
        badge.textContent = "";
      }
    }
    if (!card || !tagsEl || !notesEl) return;
    const tags = [];
    tags.push({ text: caps.version ? `${siteLabel} · ${caps.version}` : siteLabel, tone: "is-good" });
    tags.push({ text: caps.check_in ? "签到接口：支持" : "签到接口：未开启（建议页面签到）", tone: caps.check_in ? "is-good" : "is-warn" });
    const oauthList = Array.isArray(caps.oauth_providers) && caps.oauth_providers.length
      ? caps.oauth_providers.join(" / ")
      : (caps.oauth ? "支持" : "未启用");
    tags.push({ text: `OAuth：${oauthList}`, tone: "" });
    tags.push({ text: caps.turnstile ? "Turnstile：检测到" : "Turnstile：未检测到", tone: caps.turnstile ? "is-warn" : "" });
    tagsEl.replaceChildren();
    for (const item of tags) {
      const span = document.createElement("span");
      span.className = item.tone ? `probe-tag ${item.tone}` : "probe-tag";
      span.textContent = item.text;
      tagsEl.append(span);
    }
    notesEl.replaceChildren();
    for (const note of Array.isArray(rec.notes) ? rec.notes : []) {
      const li = document.createElement("li");
      li.textContent = note;
      notesEl.append(li);
    }
    card.hidden = false;
  }

  function applyProbeRecommendations({ forceApply = false } = {}) {
    if (!lastProbeResult) return [];
    const f = accountForm.elements;
    const plan = AccountEditor.planProbeRecommendations(
      lastProbeResult,
      {
        name: f.name?.value,
        base_url: f.base_url?.value,
        checkin_page_path: f.checkin_page_path?.value,
        page_path_auto_default: f.checkin_page_path?.dataset?.autoDefault === "true",
      },
      {
        isEditing: Boolean(editingAccount),
        modifiedFields: userModifiedFields,
        forceApply,
      }
    );
    const { patch, appliedLabels } = plan;
    if (patch.site_type) {
      f.site_type.value = patch.site_type;
      if (forceApply) userModifiedFields.delete("site_type");
    }
    if (patch.oauth_provider && f.oauth_provider) {
      f.oauth_provider.value = patch.oauth_provider;
    }
    if (patch.verification_auto_verify !== undefined && f.verification_auto_verify) {
      f.verification_auto_verify.checked = Boolean(patch.verification_auto_verify);
    }
    if (patch.name && f.name && (!f.name.value.trim() || f.name.dataset.autoSuggested === "true")) {
      f.name.value = patch.name;
      f.name.dataset.autoSuggested = "true";
    }
    if (patch.checkin_mode && f.checkin_mode) {
      f.checkin_mode.value = patch.checkin_mode;
    }
    if (patch.checkin_page_path && f.checkin_page_path) {
      f.checkin_page_path.value = patch.checkin_page_path;
      f.checkin_page_path.dataset.autoDefault = "true";
    }
    updateSiteFields();
    renderProbeRecommendations();
    return appliedLabels;
  }

  function validateSPAKeyInput(input) {
    if (!input) return true;
    const res = AccountEditor.validateBrowserSPAKey(input.value);
    if (!res.valid) {
      consoleDialogs.fieldError(input, res.message);
      return false;
    }
    consoleDialogs.clearError(input);
    return true;
  }

  function handlePathInputExtraction(input, { allowHash = false } = {}) {
    if (!input) return true;
    const f = accountForm.elements;
    clearFieldWarning(input);
    const result = AccountEditor.extractRelativePathFromInput(input.value, f.base_url?.value, { allowHash });
    if (result.suggestedBaseURL && f.base_url && !String(f.base_url.value || "").trim()) {
      f.base_url.value = result.suggestedBaseURL;
      maybeSuggestAccountName();
    }
    if (result.changed) {
      input.value = result.value;
      if (input.name === "checkin_page_path") {
        input.dataset.autoDefault = "false";
        renderPagePathPresets();
      }
      consoleDialogs.clearError(input);
      return true;
    }
    if (result.error) {
      consoleDialogs.fieldError(input, result.error);
      return false;
    }
    if (result.warning) {
      setFieldWarning(input, result.warning);
      return false;
    }
    return true;
  }

  function validateAccountEditorCustomRules() {
    const f = accountForm.elements;
    if (f.checkin_page_path && !f.checkin_page_path.closest?.("[hidden]")) {
      if (/^https?:\/\//i.test(String(f.checkin_page_path.value || "").trim())) {
        if (!handlePathInputExtraction(f.checkin_page_path, { allowHash: true })) {
          consoleDialogs.reveal(f.checkin_page_path);
          return false;
        }
      }
      const pageVal = String(f.checkin_page_path.value || "").trim();
      if (pageVal && !AccountEditor.validatePagePath(pageVal)) {
        consoleDialogs.fieldError(f.checkin_page_path, "请填写以 / 开头的站内路径或合法 SPA hash 路由（如 /#/dashboard）");
        consoleDialogs.reveal(f.checkin_page_path);
        return false;
      }
    }
    if (f.checkin_api_path && !f.checkin_api_path.closest?.("[hidden]")) {
      if (/^https?:\/\//i.test(String(f.checkin_api_path.value || "").trim())) {
        if (!handlePathInputExtraction(f.checkin_api_path, { allowHash: false })) {
          consoleDialogs.reveal(f.checkin_api_path);
          return false;
        }
      }
      const apiVal = String(f.checkin_api_path.value || "").trim();
      if (apiVal && !AccountEditor.validateRelativePath(apiVal)) {
        consoleDialogs.fieldError(f.checkin_api_path, "请填写有效的站内 API 路径（以 / 开头，不支持 # 片段）");
        consoleDialogs.reveal(f.checkin_api_path);
        return false;
      }
    }
    for (const key of SPA_KEY_FIELDS) {
      const input = f[key];
      if (input && !validateSPAKeyInput(input)) {
        consoleDialogs.reveal(input);
        return false;
      }
    }
    return true;
  }

  function updateCheckInModeFields() {
    syncCheckInModeOptions();
    const f = accountForm.elements;
    const siteType = f.site_type.value;
    const siteCap = AccountEditor.getSiteCapabilities(accountCapabilities, siteType);
    const checkInMode = f.checkin_mode.value;
    const isPage = checkInMode === "browser_action";
    const defaultPath = AccountEditor.defaultPagePath(accountCapabilities, siteType);
    accountForm.querySelectorAll(".page-checkin-field").forEach((node) => { node.hidden = !isPage; });
    accountForm.querySelectorAll(".custom-api-path-field").forEach((node) => {
      node.hidden = !(siteCap.supports_custom_api_path && checkInMode === "api");
    });
    const pathInput = f.checkin_page_path;
    if (pathInput) {
      pathInput.placeholder = defaultPath;
      pathInput.required = isPage;
      if (isPage && (!pathInput.value.trim() || pathInput.dataset.autoDefault === "true")) {
        pathInput.value = defaultPath;
        pathInput.dataset.autoDefault = "true";
      }
    }
    renderPagePathPresets();
    renderBuiltinAPIPaths();
  }

  function updateAuthFields() {
    const f = accountForm.elements;
    const siteType = f.site_type.value;
    const mode = f.auth_mode.value;
    const siteCap = AccountEditor.getSiteCapabilities(accountCapabilities, siteType);
    const authSpec = AccountEditor.getAuthModeCapabilities(accountCapabilities, siteType, mode);
    const visibleSecrets = new Set(authSpec.secret_fields || []);
    const configured = editingAccount?.configured_secrets || {};
    const newAuth = !editingAccount;

    accountForm.querySelectorAll(".secret-field").forEach((field) => {
      const key = field.dataset.secret;
      field.hidden = !visibleSecrets.has(key);
      const input = f[key];
      if (input) {
        input.placeholder = AccountEditor.secretPlaceholder(key, configured, secretBasePlaceholders[key] || "");
      }
    });
    accountForm.querySelectorAll(".oauth-config-field").forEach((field) => {
      field.hidden = mode !== "oauth";
    });
    const showUserID = AccountEditor.shouldShowUserID(accountCapabilities, siteType, {
      user_id_key: f.spa_user_id_key?.value,
      user_json_key: f.spa_user_json_key?.value,
    });
    accountForm.querySelectorAll(".user-id-field").forEach((field) => { field.hidden = !showUserID; });
    if (f.user_id) {
      if (siteCap.supports_user_id) {
        f.user_id.setAttribute("pattern", "[0-9]*");
      } else {
        f.user_id.removeAttribute("pattern");
      }
    }

    syncCheckInModeOptions();
    const checkInMode = f.checkin_mode.value;
    f.access_token.required = newAuth && mode === "token" && !(siteCap.supports_refresh_token && f.refresh_token.value.trim());
    f.username.required = f.password.required = newAuth && mode === "password";
    f.cookie.required = newAuth && mode === "cookie" && !(visibleSecrets.has("refresh_cookie") && f.refresh_cookie.value.trim());
    f.refresh_cookie.required = newAuth && siteType === "newapi" && mode === "cookie" && checkInMode === "login";
    f.oauth_username.required = f.oauth_password.required = newAuth && mode === "oauth" && !f.oauth_cookie.value.trim();

    for (const input of accountForm.querySelectorAll(".secret-field [aria-invalid], .user-id-field [aria-invalid]")) {
      if (input.closest("[hidden]") || (!input.required && !input.value)) consoleDialogs.clearError(input);
    }
    renderAuthModeGuidance();
    updateCheckInModeFields();
  }

  function updateSiteFields() {
    updateAuthFields();
  }

  function populateProxyOptions(selected) {
    const select = accountForm.elements.proxy_id;
    select.replaceChildren();
    const direct = document.createElement("option");
    direct.value = "";
    direct.textContent = "直连（不使用代理）";
    select.append(direct);
    for (const proxy of proxies) {
      const option = document.createElement("option");
      option.value = String(proxy.id);
      const suffix = proxy.enabled === false ? "（已停用）" : proxy.healthy === false ? "（连接异常）" : "";
      option.textContent = `${proxy.name}${suffix}`;
      select.append(option);
    }
    const wanted = selected ? String(selected) : "";
    select.value = wanted;
    if (select.value !== wanted) select.value = "";
  }

  function showAccountEditor(account = null) {
    editingAccount = account;
    lastProbeResult = null;
    userModifiedFields = new Set();
    accountForm.reset();
    const f = accountForm.elements;
    const cfg = AccountEditor.normalizeAccountConfig(account?.config);
    f.id.value = account?.id || "";
    f.name.value = account?.name || "";
    if (f.name) f.name.dataset.autoSuggested = "false";
    f.site_type.value = account?.site_type || "newapi";
    f.base_url.value = account?.base_url || "";
    f.auth_mode.value = account?.auth_mode || "token";
    f.checkin_mode.value = account?.checkin_mode || "api";
    f.checkin_at.value = account?.checkin_at || schedule.checkin_at;
    f.jitter_minutes.value = account?.jitter_minutes ?? schedule.jitter_minutes;
    f.timezone.value = account?.timezone || schedule.timezone;
    f.enabled.checked = account?.enabled ?? true;

    f.user_id.value = cfg.user_id;
    f.oauth_provider.value = cfg.oauth_provider || "github";
    f.checkin_api_path.value = cfg.checkin.api_path;
    clearFieldWarning(f.checkin_api_path);
    if (f.checkin_page_path) {
      f.checkin_page_path.value = cfg.checkin.page_path;
      f.checkin_page_path.dataset.autoDefault = cfg.checkin.page_path ? "false" : "true";
      clearFieldWarning(f.checkin_page_path);
    }
    f.verification_auto_verify.checked = cfg.verification.auto_verify;
    f.verification_response_url.value = cfg.verification.response_url;
    f.verification_response_success_key.value = cfg.verification.response_success_key;
    f.verification_success_selector.value = cfg.verification.success_selector;
    f.verification_already_selector.value = cfg.verification.already_selector;
    f.verification_challenge_selector.value = cfg.verification.challenge_selector;
    f.verification_challenge_success_selector.value = cfg.verification.challenge_success_selector;
    f.verification_challenge_token_selector.value = cfg.verification.challenge_token_selector;
    f.spa_local_token_key.value = cfg.browser_spa.local_token_key;
    f.spa_session_token_key.value = cfg.browser_spa.session_token_key;
    f.spa_user_id_key.value = cfg.browser_spa.user_id_key;
    f.spa_user_json_key.value = cfg.browser_spa.user_json_key;
    f.login_username_selector.value = cfg.login_selectors.username;
    f.login_password_selector.value = cfg.login_selectors.password;
    f.login_otp_selector.value = cfg.login_selectors.otp;
    f.login_submit_selector.value = cfg.login_selectors.submit;

    const advDetails = document.querySelector("#account-advanced-config");
    if (advDetails) advDetails.open = AccountEditor.hasAdvancedAccountConfig(cfg);
    const scheduleDetails = document.querySelector("#account-schedule-config");
    if (scheduleDetails) {
      scheduleDetails.open = Boolean(account && AccountEditor.isCustomSchedule(account, schedule));
    }
    document.querySelector("#account-editor-title").textContent = account ? "编辑签到账号" : "添加签到账号";
    document.querySelector("#account-form-message").textContent = "";
    const probeMsg = document.querySelector("#probe-message");
    if (probeMsg) {
      probeMsg.classList.remove("error-message");
      probeMsg.textContent = "";
    }
    populateProxyOptions(account?.proxy_id || 0);
    updateScheduleSummary();
    updateSiteFields();
    renderProbeRecommendations();
    consoleDialogs.open(accountDialog);
  }

  function editAccount(account) { showAccountEditor(account); }

  async function runCheckin(id) {
    const epoch = authEpoch;
    const token = sessionToken();
    accountsMessage.textContent = "正在创建签到任务…";
    try {
      const job = await api(`/api/v1/accounts/${id}/checkin`, { method: "POST" });
      if (epoch !== authEpoch || token !== sessionToken()) return;
      if (TERMINAL_JOB_STATUSES.has(job.status)) {
        const ev = job.evidence_level && job.evidence_level !== "none" ? `（证据：${job.evidence_level}）` : "";
        const reward = job.reward ? `，奖励：${job.reward}` : "";
        if (job.status === "succeeded") {
          accountsMessage.textContent = `签到完成：${job.message || "成功"}${reward}${ev}`;
        } else if (job.status === "already_checked_in") {
          accountsMessage.textContent = `今日已签：${job.message || "今天已签到"}${reward}${ev}`;
        } else {
          accountsMessage.textContent = `签到状态：${accountStatusMeta(job.status).label}。${job.error || job.message || ""}`;
        }
        await loadAccounts();
        return;
      }
      markAccountsRunningOptimistically([id], [job]);
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      accountsMessage.textContent = error.message;
    }
  }

  async function refreshAccount(id) {
    const epoch = authEpoch;
    const token = sessionToken();
    accountsMessage.textContent = "正在更新余额、模型与用量…";
    try {
      const cache = await api(`/api/v1/accounts/${id}/refresh`, { method: "POST", timeoutMs: API_LONG_TIMEOUT_MS });
      if (epoch !== authEpoch || token !== sessionToken()) return;
      if (Array.isArray(cache?.warnings) && cache.warnings.length > 0) {
        accountsMessage.textContent = `账号数据已更新（部分告警：${cache.warnings.join("；")}）`;
      } else {
        accountsMessage.textContent = "账号数据已更新。";
      }
      await loadAccounts();
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      accountsMessage.textContent = error.message;
    }
  }

  async function showLogs(account) {
    const epoch = authEpoch;
    const token = sessionToken();
    document.querySelector("#history-account").textContent = account.name;
    const content = document.querySelector("#history-content");
    const count = document.querySelector("#history-count");
    const loading = el("p", "正在读取签到记录…", "empty-state");
    content.replaceChildren(loading);
    count.textContent = "最近 30 天";
    consoleDialogs.open(historyDialog);
    try {
      const result = await api(`/api/v1/accounts/${account.id}/logs`);
      if (!loading.isConnected || epoch !== authEpoch || token !== sessionToken()) return;
      const logs = result.logs || [];
      count.textContent = `最近 30 天 · ${logs.length} 条记录`;
      if (!logs.length) { loading.textContent = "近 30 天暂无签到记录。"; return; }
      const list = el("ol", undefined, "history-list");
      for (const log of logs) {
        const row = el("li");
        const time = el("time", fmtDateTime(log.checked_in_at));
        if (log.checked_in_at) time.dateTime = log.checked_in_at;
        const details = el("details");
        const summary = el("summary", log.message || "未提供结果说明");
        const outcome = ["challenge_required", "waf_cooldown"].includes(log.status) ? log.status : (log.outcome || log.status || "unknown");
        const meta = [`记录 #${log.id}`, `账号 #${log.account_id}`, outcome, log.checked_in_at];
        if (log.reward) meta.push(`奖励 ${log.reward}`);
        const qb = formatLogQuota(log.quota_before, account);
        const qa = formatLogQuota(log.quota_after, account);
        if (qb !== null && qa !== null) meta.push(`余额 ${qb} → ${qa}`);
        else if (qa !== null) meta.push(`余额 ${qa}`);
        else if (qb !== null) meta.push(`签前余额 ${qb}`);
        if (log.evidence_level && log.evidence_level !== "none") meta.push(`证据 ${log.evidence_level}`);
        details.append(summary, el("p", meta.join(" · ")));
        row.append(time, statusBadge(outcome), details);
        list.append(row);
      }
      content.replaceChildren(list);
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (!loading.isConnected || epoch !== authEpoch || token !== sessionToken()) return;
      loading.classList.add("error-message");
      loading.textContent = `读取失败，${error.message}`;
    }
  }

  async function deleteAccount(account) {
    if (!await consoleDialogs.confirmDelete('签到账号', `将永久删除“${account.name}”及其加密凭证和签到历史。此操作无法撤销。`)) return;
    const epoch = authEpoch;
    const token = sessionToken();
    try {
      await api(`/api/v1/accounts/${account.id}`, { method: "DELETE" });
      if (epoch !== authEpoch || token !== sessionToken()) return;
      accountsMessage.textContent = "账号已删除。";
      await loadAccounts();
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      accountsMessage.textContent = error.message;
    }
  }

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    loginError.textContent = "";
    const secret = loginForm.elements.secret.value;
    consoleDialogs.busy(loginForm, true);
    try {
      const result = await api("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ admin_token: secret, password: secret }) });
      authEpoch += 1;
      sessionStorage.setItem(tokenKey, result.token);
      loginForm.reset();
      await loadDashboard();
    } catch {
      loginError.textContent = "登录失败，请检查管理员密码或令牌。";
    } finally {
      consoleDialogs.busy(loginForm, false);
    }
  });

  settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const epoch = authEpoch;
    const token = sessionToken();
    settingsMessage.textContent = "正在保存…";
    const values = new FormData(settingsForm);
    const applyToAll = Boolean(settingsForm.elements.apply_to_all_accounts?.checked);
    const buttonEl = settingsForm.querySelector("button[type=submit]");
    buttonEl.disabled = true;
    try {
      schedule = await api("/api/v1/settings", { method: "PUT", body: JSON.stringify({ checkin_at: values.get("checkin_at"), jitter_minutes: Number(values.get("jitter_minutes")), timezone: values.get("timezone"), apply_to_all_accounts: applyToAll }) });
      if (epoch !== authEpoch || token !== sessionToken()) return;
      settingsForm.elements.checkin_at.value = schedule.checkin_at;
      settingsForm.elements.jitter_minutes.value = schedule.jitter_minutes;
      settingsForm.elements.timezone.value = schedule.timezone;
      if (settingsForm.elements.apply_to_all_accounts) settingsForm.elements.apply_to_all_accounts.checked = false;
      settingsMessage.textContent = applyToAll ? "排程已保存，并已覆盖所有现有账号排程。" : "全局默认排程已保存（已保留现有账号的独立排程）。";
      if (applyToAll) await loadAccounts();
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      settingsMessage.textContent = error.message;
    } finally {
      buttonEl.disabled = false;
    }
  });

  accountForm.elements.site_type.addEventListener("change", () => {
    userModifiedFields.add("site_type");
    updateSiteFields();
    renderProbeRecommendations();
  });
  accountForm.elements.checkin_mode.addEventListener("change", () => {
    userModifiedFields.add("checkin_mode");
    updateAuthFields();
  });
  accountForm.elements.verification_auto_verify?.addEventListener("change", () => {
    userModifiedFields.add("verification_auto_verify");
  });
  accountForm.elements.oauth_provider?.addEventListener("change", () => {
    userModifiedFields.add("oauth_provider");
  });
  accountForm.elements.name?.addEventListener("input", (event) => {
    event.target.dataset.autoSuggested = "false";
  });
  accountForm.elements.base_url?.addEventListener("blur", maybeSuggestAccountName);
  for (const schedKey of ["checkin_at", "jitter_minutes", "timezone"]) {
    accountForm.elements[schedKey]?.addEventListener("input", updateScheduleSummary);
    accountForm.elements[schedKey]?.addEventListener("change", updateScheduleSummary);
  }
  accountForm.elements.checkin_page_path?.addEventListener("input", (event) => {
    event.target.dataset.autoDefault = "false";
    clearFieldWarning(event.target);
    renderPagePathPresets();
  });
  accountForm.elements.checkin_page_path?.addEventListener("blur", (event) => {
    handlePathInputExtraction(event.target, { allowHash: true });
  });
  accountForm.elements.checkin_page_path?.addEventListener("paste", (event) => {
    setTimeout(() => handlePathInputExtraction(event.target, { allowHash: true }), 0);
  });
  accountForm.elements.checkin_api_path?.addEventListener("input", (event) => {
    clearFieldWarning(event.target);
  });
  accountForm.elements.checkin_api_path?.addEventListener("blur", (event) => {
    handlePathInputExtraction(event.target, { allowHash: false });
  });
  accountForm.elements.checkin_api_path?.addEventListener("paste", (event) => {
    setTimeout(() => handlePathInputExtraction(event.target, { allowHash: false }), 0);
  });
  accountForm.elements.auth_mode.addEventListener("change", updateAuthFields);
  for (const key of ["refresh_token", "refresh_cookie", "oauth_cookie", "spa_user_id_key", "spa_user_json_key"]) {
    accountForm.elements[key]?.addEventListener("input", updateAuthFields);
  }
  for (const key of SPA_KEY_FIELDS) {
    accountForm.elements[key]?.addEventListener("input", (event) => validateSPAKeyInput(event.target));
    accountForm.elements[key]?.addEventListener("blur", (event) => validateSPAKeyInput(event.target));
  }

  function upsertLatestAccount(saved) {
    if (!saved || !saved.id) return;
    const idx = latestAccounts.findIndex((item) => Number(item.id) === Number(saved.id));
    if (idx >= 0) {
      latestAccounts = latestAccounts.map((item, i) => (i === idx ? saved : item));
    } else {
      latestAccounts = [...latestAccounts, saved];
    }
  }

  async function submitAccountForm(mode = "save", triggerButton = null) {
    if (accountForm.getAttribute("aria-busy") === "true") return;
    const nativeErrors = Array.from(accountForm.elements || []).filter((input) => !consoleDialogs.validate(input));
    if (nativeErrors.length) {
      consoleDialogs.reveal(nativeErrors[0]);
      return;
    }
    if (!validateAccountEditorCustomRules()) return;
    const id = accountForm.elements.id.value;
    const payload = AccountEditor.buildAccountPayload(collectAccountFormFields(), accountCapabilities);
    const epoch = authEpoch;
    const token = sessionToken();
    const current = consoleDialogs.busy(accountForm, true, triggerButton);
    let saved = null;
    try {
      saved = await api(id ? `/api/v1/accounts/${id}` : "/api/v1/accounts", {
        method: id ? "PUT" : "POST",
        body: JSON.stringify(payload),
      });
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      if (current()) consoleDialogs.saveError(accountForm, error.message);
      if (current()) consoleDialogs.busy(accountForm, false);
      return;
    }
    if (epoch !== authEpoch || token !== sessionToken()) return;
    // Immediately bind the persisted account ID so subsequent retries can never duplicate it.
    if (saved && saved.id) {
      editingAccount = saved;
      accountForm.elements.id.value = String(saved.id);
    }
    if (current()) {
      consoleDialogs.busy(accountForm, false);
      accountDialog.close();
    }
    if (mode !== "save_and_test" || !saved?.id) {
      accountsMessage.textContent = "账号已保存。";
      await loadAccounts();
      return;
    }
    upsertLatestAccount(saved);
    accountsMessage.textContent = `账号「${saved.name || payload.name}」已保存，正在触发立即签到测试…`;
    try {
      const job = await api(`/api/v1/accounts/${saved.id}/checkin`, { method: "POST" });
      if (epoch !== authEpoch || token !== sessionToken()) return;
      if (TERMINAL_JOB_STATUSES.has(job.status)) {
        const ev = job.evidence_level && job.evidence_level !== "none" ? `（证据：${job.evidence_level}）` : "";
        const reward = job.reward ? `，奖励：${job.reward}` : "";
        if (job.status === "succeeded") {
          accountsMessage.textContent = `账号已保存并签到完成：${job.message || "成功"}${reward}${ev}`;
        } else if (job.status === "already_checked_in") {
          accountsMessage.textContent = `账号已保存，今日已签：${job.message || "今天已签到"}${reward}${ev}`;
        } else {
          accountsMessage.textContent = `账号已保存，签到测试状态：${accountStatusMeta(job.status).label}。${job.error || job.message || ""}`;
        }
        await loadAccounts();
        return;
      }
      markAccountsRunningOptimistically([saved.id], [job]);
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      accountsMessage.textContent = `账号「${saved.name || payload.name}」已保存，但立即签到测试触发失败：${error.message}`;
      await loadAccounts();
    }
  }

  accountForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submitter = event.submitter || accountForm.querySelector('button[type="submit"]');
    const mode = submitter?.dataset?.submitMode || "save";
    await submitAccountForm(mode, submitter);
  });

  document.querySelector("#save-and-test-account")?.addEventListener("click", async (event) => {
    await submitAccountForm("save_and_test", event.currentTarget);
  });

  async function runSiteProbe({ forceAuto = false } = {}) {
    const epoch = authEpoch;
    const token = sessionToken();
    const message = document.querySelector("#probe-message");
    const address = accountForm.elements.base_url;
    if (!consoleDialogs.validate(address)) return consoleDialogs.reveal(address);
    const useAuto = forceAuto || (!editingAccount && !userModifiedFields.has("site_type"));
    const requestSiteType = useAuto ? "auto" : accountForm.elements.site_type.value;
    message.classList.remove("error-message");
    message.textContent = useAuto ? "正在自动识别并探测站点…" : "正在探测站点能力…";
    try {
      const result = await api("/api/v1/providers/probe", {
        method: "POST",
        body: JSON.stringify({
          site_type: requestSiteType,
          base_url: accountForm.elements.base_url.value,
          proxy_id: Number(accountForm.elements.proxy_id.value || 0),
        }),
      });
      if (epoch !== authEpoch || token !== sessionToken()) return;
      lastProbeResult = result;
      if (forceAuto) userModifiedFields.delete("site_type");
      const applied = applyProbeRecommendations({ forceApply: false });
      maybeSuggestAccountName();
      const capabilities = result.capabilities || {};
      const siteLabel = result.site_type === "sub2api" ? "Sub2API" : "NewAPI";
      const prefix = result.detected_auto ? `已自动识别为 ${siteLabel}` : `探测成功（${siteLabel}）`;
      const ver = capabilities.legacy ? " · legacy 兼容模式" : capabilities.version ? ` · ${capabilities.version}` : "";
      const appliedHint = applied.length ? `；已自动应用：${applied.join("、")}` : "";
      message.textContent = `${prefix}${ver}${appliedHint}`;
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      message.classList.add("error-message");
      message.textContent = error.message;
    }
  }

  document.querySelector("#probe-site")?.addEventListener("click", () => {
    void runSiteProbe({ forceAuto: false });
  });
  document.querySelector("#probe-site-auto")?.addEventListener("click", () => {
    void runSiteProbe({ forceAuto: true });
  });
  document.querySelector("#apply-probe-recommendations")?.addEventListener("click", () => {
    const applied = applyProbeRecommendations({ forceApply: true });
    const message = document.querySelector("#probe-message");
    if (message) {
      message.classList.remove("error-message");
      message.textContent = applied.length ? `已应用推荐配置：${applied.join("、")}` : "当前配置已与推荐一致。";
    }
  });

  document.querySelector("#add-account").addEventListener("click", () => showAccountEditor());
  document.querySelector("#run-all").addEventListener("click", async () => {
    const epoch = authEpoch;
    const token = sessionToken();
    accountsMessage.textContent = "正在提交全量签到任务…";
    try {
      const result = await api("/api/v1/checkin/run-all", { method: "POST" });
      if (epoch !== authEpoch || token !== sessionToken()) return;
      const jobs = Array.isArray(result.jobs) ? result.jobs : [];
      const activeJobs = jobs.filter((job) => job && !TERMINAL_JOB_STATUSES.has(job.status));
      if (activeJobs.length > 0) {
        markAccountsRunningOptimistically(activeJobs.map((job) => job.account_id), activeJobs);
      } else {
        accountsMessage.textContent = `已提交 ${jobs.length} 个签到任务。`;
        await loadAccounts();
      }
    } catch (error) {
      if (setAuthError(error, epoch, token)) return;
      if (epoch !== authEpoch || token !== sessionToken()) return;
      accountsMessage.textContent = error.message;
    }
  });
  document.querySelectorAll("[data-stats-window]").forEach((btn) => {
    btn.addEventListener("click", () => {
      statsWindow = btn.dataset.statsWindow;
      document.querySelectorAll("[data-stats-window]").forEach((node) => {
        node.setAttribute("aria-selected", String(node === btn));
      });
      void loadUsageSummary(false);
    });
  });

  document.querySelectorAll("[data-stats-dim]").forEach((btn) => {
    btn.addEventListener("click", () => {
      statsDim = btn.dataset.statsDim;
      document.querySelectorAll("[data-stats-dim]").forEach((node) => {
        node.setAttribute("aria-selected", String(node === btn));
      });
      if (statsData) renderUsageSummary();
      else void loadUsageSummary(false);
    });
  });

  document.querySelector("#stats-refresh")?.addEventListener("click", () => {
    void loadUsageSummary(true);
  });
  const intervalSelect = document.querySelector("#dashboard-refresh-interval");
  intervalSelect?.addEventListener("change", async () => {
    const prior = refreshIntervalSeconds;
    const next = Number(intervalSelect.value);
    if (!dashboardRefreshIntervals.includes(next)) { applyRefreshIntervalControl(prior); return; }
    refreshIntervalSeconds = next;
    intervalSelect.disabled = true;
    try { await saveDashboardPreferences({ auto_refresh_seconds: refreshIntervalSeconds }); resetDashboardRefreshTimer(); }
    catch (error) { refreshIntervalSeconds = prior; applyRefreshIntervalControl(prior); document.querySelector("#stats-meta").textContent = `自动刷新设置未保存：${error.message}`; }
    finally { intervalSelect.disabled = false; }
  });
  document.querySelector("#retain-audit-screenshots")?.addEventListener("change", async (event) => {
    const toggle = event.currentTarget, desired = toggle.checked, status = document.querySelector("#audit-setting-status");
    toggle.disabled = true; status.textContent = "保存中…";
    try { const saved = await saveEvidencePreferences({ retain_redacted_screenshots: desired }); toggle.checked = saved.retain_redacted_screenshots; status.textContent = toggle.checked ? "已启用，后续仅保留脱敏成功的截图" : "已关闭，不保存新截图"; }
    catch (error) { toggle.checked = !desired; status.textContent = `保存失败，已恢复原设置：${error.message}`; }
    finally { toggle.disabled = false; }
  });

  logoutButton.addEventListener("click", () => { authEpoch += 1; stopPolling(true); clearDashboardRefreshTimer(); sessionStorage.removeItem(tokenKey); window.dispatchEvent(new Event('ach:expired')); displayLogin(); });
  window.addEventListener('ach:expired', () => { setAuthError({ status: 401 }); });
  window.addEventListener('ach:proxies-updated', () => {
    const epoch = authEpoch;
    const token = sessionToken();
    if (!token) return;
    void api("/api/v1/proxies").then((res) => {
      if (epoch !== authEpoch || token !== sessionToken()) return;
      proxies = res.proxies || [];
    }).catch(() => {});
  });
  window.addEventListener('beforeunload', () => { stopPolling(false); clearDashboardRefreshTimer(); });

  refreshHealth();
  if (sessionToken()) loadDashboard();
  else displayLogin();
})();
