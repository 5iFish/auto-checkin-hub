"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const staticDir = path.join(__dirname, "static");
const dialogsJS = fs.readFileSync(path.join(staticDir, "dialogs.js"), "utf8");
const appJS = fs.readFileSync(path.join(staticDir, "app.js"), "utf8");

function makeElement(tag = "div") {
  const element = {
    tagName: tag.toUpperCase(),
    className: "",
    textContent: "",
    scrollTop: 0,
    isConnected: true,
    open: false,
    dataset: {},
    attrs: new Map(),
    listeners: new Map(),
    nodes: new Map(),
    focusCount: 0,
    pointerCaptures: new Set(),
    classList: {
      add(name) { if (!element.className.split(/\s+/).includes(name)) element.className = `${element.className} ${name}`.trim(); },
      remove(name) { element.className = element.className.split(/\s+/).filter((item) => item && item !== name).join(" "); },
    },
    style: { setProperty() {}, removeProperty() {} },
    setAttribute(name, value) { element.attrs.set(name, String(value)); },
    getAttribute(name) { return element.attrs.get(name) ?? null; },
    querySelector(selector) { return element.nodes.get(selector) ?? null; },
    querySelectorAll() { return []; },
    closest() { return element.dialogAncestor ?? null; },
    addEventListener(type, listener, options = {}) {
      const entries = element.listeners.get(type) || [];
      entries.push({ listener, signal: options?.signal, once: Boolean(options?.once) });
      element.listeners.set(type, entries);
    },
    dispatchEvent(event) {
      event.target ||= element;
      event.currentTarget = element;
      const entries = element.listeners.get(event.type) || [];
      for (const entry of [...entries]) {
        if (entry.signal?.aborted) continue;
        entry.listener(event);
        if (entry.once) element.listeners.set(event.type, (element.listeners.get(event.type) || []).filter((item) => item !== entry));
      }
    },
    click() { element.dispatchEvent({ type: "click", preventDefault() {} }); },
    showModal() { element.open = true; element.showModalCount = (element.showModalCount || 0) + 1; },
    close() { element.open = false; element.dispatchEvent({ type: "close" }); },
    focus() { element.focusCount += 1; },
    setPointerCapture(id) { element.pointerCaptures.add(id); },
    hasPointerCapture(id) { return element.pointerCaptures.has(id); },
    releasePointerCapture(id) { element.pointerCaptures.delete(id); },
    removeAttribute(name) { element.attrs.delete(name); if (name === "src") element.src = ""; },
    getBoundingClientRect() { return { left: 0, top: 0, width: 1280, height: 900 }; },
  };
  return element;
}

function createDialogsContext() {
  const nodes = new Map();
  const getNode = (selector) => {
    if (!nodes.has(selector)) nodes.set(selector, makeElement(selector.includes("dialog") ? "dialog" : "div"));
    return nodes.get(selector);
  };
  const document = {
    documentElement: makeElement("html"),
    body: makeElement("body"),
    activeElement: null,
    querySelector: getNode,
    querySelectorAll(selector) {
      if (selector === "[data-close]") return [getNode("#takeover-close")];
      return [];
    },
    createElement: (tag) => makeElement(tag),
  };
  document.activeElement = makeElement("button");
  return {
    nodes,
    document,
    context: {
      document,
      window: { innerWidth: 1280, scrollX: 0, scrollY: 0, scrollTo() {} },
    },
  };
}

test("consoleDialogs.open supports dialogs without a body and preserves scroll reset and focus restore", () => {
  const env = createDialogsContext();
  const bodyDialog = makeElement("dialog");
  const body = makeElement();
  body.scrollTop = 42;
  bodyDialog.nodes.set(".dialog-body", body);
  const lightDialog = makeElement("dialog");
  const confirmation = makeElement("dialog");
  const fallback = makeElement("button");
  env.nodes.set("#confirm-accept", makeElement("button"));
  env.context.document.querySelector = (selector) => selector === "#confirm-dialog" ? confirmation
    : selector === ".tab.active" ? fallback
      : env.nodes.get(selector) ?? null;
  vm.runInNewContext(dialogsJS, env.context);
  env.context.lightDialog = lightDialog;
  env.context.bodyDialog = bodyDialog;
  assert.doesNotThrow(() => vm.runInContext("consoleDialogs.open(lightDialog)", env.context));
  assert.equal(lightDialog.open, true);
  assert.equal(lightDialog.showModalCount, 1);
  lightDialog.close();

  const opener = makeElement("button");
  env.context.document.activeElement = opener;
  vm.runInContext("consoleDialogs.open(bodyDialog)", env.context);
  assert.equal(body.scrollTop, 0);
  bodyDialog.close();
  assert.equal(opener.focusCount, 1);
});

test("browser takeover opens, streams frames and inputs, and cleans up on every close path", async () => {
  const env = createDialogsContext();
  const { document, context } = env;
  const dialog = makeElement("dialog");
  const frame = makeElement("img");
  const status = makeElement("p");
  const closeButton = makeElement("button");
  const reconnectButton = makeElement("button");
  const clearButton = makeElement("button");
  const stopButton = makeElement("button");
  closeButton.dialogAncestor = dialog;
  document.nodes = new Map([
    ["#confirm-dialog", makeElement("dialog")],
    ["#confirm-accept", makeElement("button")],
    ["#browser-takeover-dialog", dialog],
    ["#browser-takeover-frame", frame],
    ["#browser-takeover-status", status],
    ["#browser-takeover-reconnect", reconnectButton],
    ["#browser-takeover-clear", clearButton],
    ["#browser-takeover-stop", stopButton],
    ["#accounts-message", makeElement("p")],
    [".tab.active", makeElement("button")],
  ]);
  document.querySelector = (selector) => document.nodes.get(selector) ?? null;
  document.querySelectorAll = (selector) => selector === "[data-close]" ? [closeButton] : [];

  const tickets = [];
  const sockets = [];
  const revoked = [];
  let loadCount = 0;
  let checkinCount = 0;
  class MockSocket {
    constructor(url) { this.url = String(url); this.readyState = 0; this.listeners = new Map(); this.sent = []; sockets.push(this); }
    addEventListener(type, listener, options = {}) {
      const entries = this.listeners.get(type) || [];
      entries.push({ listener, signal: options?.signal });
      this.listeners.set(type, entries);
    }
    dispatch(type, data) {
      for (const entry of [...(this.listeners.get(type) || [])]) {
        if (!entry.signal?.aborted) entry.listener({ type, data });
      }
    }
    send(message) { this.sent.push(JSON.parse(message)); }
    close() { this.readyState = MockSocket.CLOSED; this.dispatch("close"); }
  }
  MockSocket.OPEN = 1;
  MockSocket.CLOSED = 3;
  class MockURL extends URL {
    static createObjectURL() { return `blob:frame-${sockets.length}`; }
    static revokeObjectURL(value) { revoked.push(value); }
  }
  Object.assign(context, {
    URL: MockURL,
    WebSocket: MockSocket,
    AbortController,
    performance: { now: () => 100 },
    navigator: {},
    window: { innerWidth: 1280, scrollX: 0, scrollY: 0, location: { href: "http://localhost/", protocol: "http:" }, scrollTo() {} },
    api: async (url) => { tickets.push(url); return { ticket: `ticket-${tickets.length}` }; },
    loadAccounts: async () => { loadCount += 1; },
    runCheckin: async () => { checkinCount += 1; },
    accountsMessage: makeElement("p"),
  });
  vm.runInNewContext(dialogsJS, context);
  const start = appJS.indexOf("  async function openBrowserTakeover(account)");
  const end = appJS.indexOf("  function renderAccount(account)", start);
  assert.ok(start >= 0 && end > start, "takeover implementation should be present");
  vm.runInContext(`let activeBrowserTakeover = null;\n${appJS.slice(start, end)}`, context);
  const flush = async () => { for (let index = 0; index < 12; index += 1) await Promise.resolve(); };
  const activeFrameListeners = () => [...frame.listeners.values()].flat().filter((entry) => !entry.signal?.aborted).length;

  await vm.runInContext("openBrowserTakeover({ id: 7 })", context);
  await flush();
  assert.equal(dialog.open, true, "showModal must open takeover dialog without a dialog-body");
  assert.equal(dialog.showModalCount, 1);
  assert.deepEqual(tickets, ["/api/v1/browser/sessions/7/ticket"]);
  assert.equal(sockets.length, 1);
  const firstSocket = sockets[0];
  assert.equal(firstSocket.url, "ws://localhost/api/v1/browser/sessions/7/stream?ticket=ticket-1");
  assert.equal(firstSocket.binaryType, "blob");
  assert.equal(activeFrameListeners(), 10);
  assert.equal(frame.getAttribute("draggable"), "false");
  let dragPrevented = false;
  frame.dispatchEvent({ type: "dragstart", preventDefault() { dragPrevented = true; } });
  assert.equal(dragPrevented, true, "dragstart must be prevented");
  firstSocket.readyState = MockSocket.OPEN;
  firstSocket.dispatch("open");
  firstSocket.dispatch("message", new Blob(["image"]));
  assert.match(frame.src, /^blob:frame-/);
  frame.dispatchEvent({ type: "click", clientX: 100, clientY: 200 });
  frame.dispatchEvent({ type: "pointerdown", pointerId: 3, button: 0, clientX: 10, clientY: 20, preventDefault() {} });
  frame.dispatchEvent({ type: "pointermove", pointerId: 3, clientX: 50, clientY: 60 });
  frame.dispatchEvent({ type: "pointerup", pointerId: 3, clientX: 50, clientY: 60 });
  frame.dispatchEvent({ type: "click", clientX: 50, clientY: 60, preventDefault() {} });
  frame.dispatchEvent({ type: "pointermove", clientX: 120, clientY: 240 });
  frame.dispatchEvent({ type: "wheel", deltaX: 5, deltaY: 20, preventDefault() {} });
  frame.dispatchEvent({ type: "keydown", key: "a", ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, preventDefault() {} });
  assert.deepEqual(firstSocket.sent.map((message) => message.type), ["click", "mouse_down", "move", "mouse_up", "wheel", "text"]);
  assert.deepEqual(firstSocket.sent[1], { type: "mouse_down", x: 10, y: 20 });
  assert.deepEqual(firstSocket.sent[2], { type: "move", x: 50, y: 60 });
  assert.deepEqual(firstSocket.sent[3], { type: "mouse_up", x: 50, y: 60 });
  assert.equal(frame.pointerCaptures.size, 0, "pointerup releases pointer capture");

  frame.dispatchEvent({ type: "pointerdown", pointerId: 5, button: 0, clientX: 80, clientY: 90, preventDefault() {} });
  frame.dispatchEvent({ type: "pointerup", pointerId: 5, clientX: 80, clientY: 90 });
  frame.dispatchEvent({ type: "click", clientX: 80, clientY: 90, preventDefault() {} });
  assert.deepEqual(firstSocket.sent.slice(-2), [
    { type: "mouse_down", x: 80, y: 90 },
    { type: "mouse_up", x: 80, y: 90 },
  ], "a stationary pointer gesture dispatches exactly one remote click sequence");

  frame.dispatchEvent({ type: "pointerdown", pointerId: 4, button: 0, clientX: 100, clientY: 100, preventDefault() {} });
  frame.dispatchEvent({ type: "pointercancel", pointerId: 4, clientX: 110, clientY: 110 });
  assert.deepEqual(firstSocket.sent.slice(-2).map((message) => message.type), ["mouse_down", "mouse_up"]);
  assert.equal(frame.pointerCaptures.size, 0, "pointercancel releases pointer capture");

  firstSocket.readyState = MockSocket.CLOSED;
  firstSocket.dispatch("close");
  reconnectButton.click();
  await flush();
  assert.equal(tickets.length, 2, "reconnect should request a fresh ticket");
  assert.equal(sockets.length, 2);

  const beforeClear = sockets[1];
  beforeClear.readyState = MockSocket.OPEN;
  clearButton.click();
  assert.equal(frame.src, "");
  assert.equal(beforeClear.readyState, MockSocket.CLOSED);
  assert.ok(revoked.length >= 1, "clear should revoke the current blob URL");
  assert.equal(activeFrameListeners(), 0, "clear should remove frame event listeners");
  const sentAfterClear = beforeClear.sent.length;
  frame.dispatchEvent({ type: "click", clientX: 100, clientY: 100 });
  assert.equal(beforeClear.sent.length, sentAfterClear, "aborted frame listeners should not send after clear");

  reconnectButton.click();
  await flush();
  assert.equal(tickets.length, 3, "reconnect after clear should reopen and request a ticket");
  stopButton.click();
  assert.equal(dialog.open, false, "stop should close the dialog");
  assert.equal(sockets[2].readyState, MockSocket.CLOSED);
  assert.equal(activeFrameListeners(), 0, "stop should remove frame event listeners");

  await vm.runInContext("openBrowserTakeover({ id: 7 })", context);
  await flush();
  closeButton.click();
  assert.equal(dialog.open, false, "close button should close the dialog");
  assert.equal(sockets[3].readyState, MockSocket.CLOSED);
  assert.equal(activeFrameListeners(), 0, "close should remove frame event listeners");

  await vm.runInContext("openBrowserTakeover({ id: 7 })", context);
  await flush();
  sockets[4].readyState = MockSocket.OPEN;
  sockets[4].dispatch("message", JSON.stringify({ type: "authenticated" }));
  await flush();
  assert.equal(dialog.open, false, "successful login should close takeover dialog");
  assert.equal(loadCount, 1);
  assert.equal(checkinCount, 1, "successful login should resume check-in");
  assert.equal(activeFrameListeners(), 0, "successful login should remove frame event listeners");
});

function setupTakeoverHarness(options = {}) {
  const env = createDialogsContext();
  const { document, context } = env;
  const dialog = makeElement("dialog");
  const frame = makeElement("img");
  frame.naturalWidth = options.naturalWidth ?? 1280;
  frame.naturalHeight = options.naturalHeight ?? 900;
  if (options.rect) {
    frame.getBoundingClientRect = () => options.rect;
  }
  const status = makeElement("p");
  const closeButton = makeElement("button");
  const reconnectButton = makeElement("button");
  const clearButton = makeElement("button");
  const stopButton = makeElement("button");
  closeButton.dialogAncestor = dialog;
  document.nodes = new Map([
    ["#confirm-dialog", makeElement("dialog")],
    ["#confirm-accept", makeElement("button")],
    ["#browser-takeover-dialog", dialog],
    ["#browser-takeover-frame", frame],
    ["#browser-takeover-status", status],
    ["#browser-takeover-reconnect", reconnectButton],
    ["#browser-takeover-clear", clearButton],
    ["#browser-takeover-stop", stopButton],
    ["#accounts-message", makeElement("p")],
    [".tab.active", makeElement("button")],
  ]);
  document.querySelector = (selector) => document.nodes.get(selector) ?? null;
  document.querySelectorAll = (selector) => selector === "[data-close]" ? [closeButton] : [];

  let now = options.startTime ?? 1000;
  const sockets = [];
  const revoked = [];
  let blobSeq = 0;
  class MockSocket {
    constructor(url) { this.url = String(url); this.readyState = 0; this.listeners = new Map(); this.sent = []; sockets.push(this); }
    addEventListener(type, listener, opts = {}) {
      const entries = this.listeners.get(type) || [];
      entries.push({ listener, signal: opts?.signal });
      this.listeners.set(type, entries);
    }
    dispatch(type, data) {
      for (const entry of [...(this.listeners.get(type) || [])]) {
        if (!entry.signal?.aborted) entry.listener({ type, data });
      }
    }
    send(message) { this.sent.push(JSON.parse(message)); }
    close() { this.readyState = MockSocket.CLOSED; this.dispatch("close"); }
  }
  MockSocket.OPEN = 1;
  MockSocket.CLOSED = 3;
  class MockURL extends URL {
    static createObjectURL() { blobSeq += 1; return `blob:frame-${blobSeq}`; }
    static revokeObjectURL(value) { revoked.push(value); }
  }
  const timers = new Map();
  let timerSeq = 0;
  Object.assign(context, {
    URL: MockURL,
    WebSocket: MockSocket,
    AbortController,
    performance: { now: () => now },
    setTimeout: (fn) => { timerSeq += 1; timers.set(timerSeq, fn); return timerSeq; },
    clearTimeout: (id) => { timers.delete(id); },
    navigator: {},
    window: { innerWidth: 1280, scrollX: 0, scrollY: 0, location: { href: "http://localhost/", protocol: "http:" }, scrollTo() {} },
    api: async () => ({ ticket: "ticket-1" }),
    loadAccounts: async () => {},
    runCheckin: async () => {},
    accountsMessage: makeElement("p"),
  });
  vm.runInNewContext(dialogsJS, context);
  const start = appJS.indexOf("  async function openBrowserTakeover(account)");
  const end = appJS.indexOf("  function renderAccount(account)", start);
  vm.runInContext(`let activeBrowserTakeover = null;\n${appJS.slice(start, end)}`, context);
  const flush = async () => { for (let i = 0; i < 12; i += 1) await Promise.resolve(); };
  const runTimers = () => {
    const entries = [...timers.entries()];
    timers.clear();
    for (const [, fn] of entries) fn();
  };
  return {
    context,
    dialog,
    frame,
    sockets,
    revoked,
    flush,
    runTimers,
    setNow(value) { now = value; },
    async open() {
      await vm.runInContext("openBrowserTakeover({ id: 7 })", context);
      await flush();
      const socket = sockets[sockets.length - 1];
      socket.readyState = MockSocket.OPEN;
      socket.dispatch("open");
      return socket;
    },
  };
}

test("browser takeover maps object-fit:contain pillarbox and letterbox coordinates accurately", async () => {
  // Pillarbox case: 1440x780 desktop where img box is 1280x577.2 around 1280x900 content.
  const rect = { left: 20, top: 60, width: 1280, height: 577.2 };
  const renderedH = 577.2;
  const renderedW = renderedH * (1280 / 900);
  const offsetX = (1280 - renderedW) / 2;
  const harness = setupTakeoverHarness({ rect, naturalWidth: 1280, naturalHeight: 900 });
  const socket = await harness.open();
  const { frame } = harness;

  // Clicking inside the left black bar is ignored (non-drag).
  frame.dispatchEvent({ type: "click", clientX: rect.left + offsetX - 10, clientY: rect.top + 200 });
  frame.dispatchEvent({ type: "pointerdown", pointerId: 1, button: 0, clientX: rect.left + 10, clientY: rect.top + 200, preventDefault() {} });
  assert.equal(socket.sent.length, 0, "clicking in pillarbox margin must not send events");

  // Slider drag from x=511 to x=769 at y=450 must map within < 0.5px error.
  const toClientX = (pageX) => rect.left + offsetX + (pageX / 1280) * renderedW;
  const toClientY = (pageY) => rect.top + (pageY / 900) * renderedH;
  frame.dispatchEvent({ type: "pointerdown", pointerId: 1, button: 0, clientX: toClientX(511), clientY: toClientY(450), preventDefault() {} });
  harness.setNow(1020);
  frame.dispatchEvent({ type: "pointermove", pointerId: 1, pointerType: "mouse", buttons: 1, clientX: toClientX(640), clientY: toClientY(450) });
  harness.setNow(1040);
  frame.dispatchEvent({ type: "pointermove", pointerId: 1, pointerType: "mouse", buttons: 1, clientX: toClientX(769), clientY: toClientY(450) });
  // Dragging past right image edge into right black bar clamps cleanly to x=1280.
  harness.setNow(1060);
  frame.dispatchEvent({ type: "pointermove", pointerId: 1, pointerType: "mouse", buttons: 1, clientX: rect.left + rect.width - 5, clientY: toClientY(450) });
  frame.dispatchEvent({ type: "pointerup", pointerId: 1, clientX: toClientX(769), clientY: toClientY(450) });

  assert.equal(socket.sent[0].type, "mouse_down");
  assert.ok(Math.abs(socket.sent[0].x - 511) < 0.5, `knob x error too large: ${socket.sent[0].x}`);
  assert.ok(Math.abs(socket.sent[0].y - 450) < 0.5, `knob y error too large: ${socket.sent[0].y}`);
  assert.equal(socket.sent[1].type, "move");
  assert.ok(Math.abs(socket.sent[1].x - 640) < 0.5, `mid x error too large: ${socket.sent[1].x}`);
  assert.equal(socket.sent[2].type, "move");
  assert.ok(Math.abs(socket.sent[2].x - 769) < 0.5, `end x error too large: ${socket.sent[2].x}`);
  assert.equal(socket.sent[3].type, "move");
  assert.equal(socket.sent[3].x, 1280, "dragging into right pillarbox must clamp to 1280");
  assert.equal(socket.sent[4].type, "mouse_up");
  assert.ok(Math.abs(socket.sent[4].x - 769) < 0.5);

  // Letterbox case: narrow tall box 640x800 around 1280x900 content.
  const narrowRect = { left: 10, top: 20, width: 640, height: 800 };
  const lb = setupTakeoverHarness({ rect: narrowRect, naturalWidth: 1280, naturalHeight: 900 });
  const lbSocket = await lb.open();
  const lbH = 640 / (1280 / 900); // 450
  const offsetY = (800 - lbH) / 2; // 175
  // Click in top black bar ignored.
  lb.frame.dispatchEvent({ type: "click", clientX: narrowRect.left + 320, clientY: narrowRect.top + 50 });
  assert.equal(lbSocket.sent.length, 0, "clicking in letterbox margin must be ignored");
  // Click exact center maps to (640, 450).
  lb.frame.dispatchEvent({ type: "click", clientX: narrowRect.left + 320, clientY: narrowRect.top + offsetY + lbH / 2 });
  assert.ok(Math.abs(lbSocket.sent[0].x - 640) < 0.5);
  assert.ok(Math.abs(lbSocket.sent[0].y - 450) < 0.5);
  // Dragging past bottom black bar clamps to y=900.
  lb.frame.dispatchEvent({ type: "pointerdown", pointerId: 2, button: 0, clientX: narrowRect.left + 320, clientY: narrowRect.top + offsetY + lbH / 2, preventDefault() {} });
  lb.setNow(1020);
  lb.frame.dispatchEvent({ type: "pointermove", pointerId: 2, pointerType: "mouse", buttons: 1, clientX: narrowRect.left + 320, clientY: narrowRect.top + 790 });
  assert.equal(lbSocket.sent[2].y, 900, "dragging into bottom letterbox must clamp to 900");
});

test("browser takeover drag sampling, pointer isolation, error resilience, and blob revocation", async () => {
  const harness = setupTakeoverHarness({ startTime: 1000 });
  const socket = await harness.open();
  const { frame, revoked } = harness;

  // 1) Pre-press hover must NOT eat the first drag move right after pointerdown.
  frame.dispatchEvent({ type: "pointermove", pointerId: 1, pointerType: "mouse", buttons: 0, clientX: 200, clientY: 300 });
  assert.deepEqual(socket.sent.slice(-1), [{ type: "move", x: 200, y: 300 }]);
  harness.setNow(1010);
  const focusBefore = frame.focusCount;
  // setPointerCapture throwing must NOT prevent mouse_down from sending.
  frame.setPointerCapture = () => { throw new Error("NotFoundError"); };
  frame.dispatchEvent({ type: "pointerdown", pointerId: 1, button: 0, clientX: 200, clientY: 300, preventDefault() {} });
  assert.equal(frame.focusCount, focusBefore + 1, "pointerdown should refocus frame");
  harness.setNow(1015);
  frame.dispatchEvent({ type: "pointermove", pointerId: 1, pointerType: "mouse", buttons: 1, clientX: 240, clientY: 300 });
  // Non-captured pointerId must be ignored during active drag.
  harness.setNow(1040);
  frame.dispatchEvent({ type: "pointermove", pointerId: 99, pointerType: "touch", clientX: 900, clientY: 100 });
  // Within 16ms of 1015 -> throttled into pendingDragPoint, then flushed before mouse_up on pointerup.
  harness.setNow(1025);
  frame.dispatchEvent({ type: "pointermove", pointerId: 1, pointerType: "mouse", buttons: 1, clientX: 280, clientY: 300 });
  harness.setNow(1028);
  frame.dispatchEvent({ type: "pointerup", pointerId: 1, clientX: 300, clientY: 300 });
  assert.deepEqual(socket.sent.slice(1), [
    { type: "mouse_down", x: 200, y: 300 },
    { type: "move", x: 240, y: 300 },
    { type: "move", x: 300, y: 300 },
    { type: "mouse_up", x: 300, y: 300 },
  ], "first drag move must not be eaten, foreign pointerId must be ignored, and trailing move must flush before mouse_up");

  // 2) After pointerup without a following click (e.g. released outside frame), macrotask clears suppressClick
  //    so the next standalone click is NOT swallowed.
  harness.runTimers();
  frame.dispatchEvent({ type: "click", clientX: 400, clientY: 400 });
  assert.deepEqual(socket.sent.slice(-1), [{ type: "click", x: 400, y: 400 }]);

  // 3) Mouse pointermove with buttons === 0 during drag triggers automatic mouse_up (anti-sticky).
  harness.setNow(1100);
  frame.dispatchEvent({ type: "pointerdown", pointerId: 2, button: 0, clientX: 100, clientY: 100, preventDefault() {} });
  harness.setNow(1120);
  frame.dispatchEvent({ type: "pointermove", pointerId: 2, pointerType: "mouse", buttons: 0, clientX: 150, clientY: 100 });
  assert.deepEqual(socket.sent.slice(-2), [
    { type: "mouse_down", x: 100, y: 100 },
    { type: "mouse_up", x: 150, y: 100 },
  ], "mouse pointermove with buttons===0 must auto-release drag");

  // 4) Second pointerdown while already down releases old press first.
  harness.setNow(1200);
  frame.dispatchEvent({ type: "pointerdown", pointerId: 3, button: 0, clientX: 110, clientY: 110, preventDefault() {} });
  frame.dispatchEvent({ type: "pointerdown", pointerId: 4, button: 0, clientX: 120, clientY: 120, preventDefault() {} });
  assert.deepEqual(socket.sent.slice(-3), [
    { type: "mouse_down", x: 110, y: 110 },
    { type: "mouse_up", x: 110, y: 110 },
    { type: "mouse_down", x: 120, y: 120 },
  ]);
  frame.dispatchEvent({ type: "pointerup", pointerId: 4, clientX: 120, clientY: 120 });

  // 5) Blob URL revocation waits for new frame load event instead of revoking prematurely.
  socket.dispatch("message", new Blob(["frame-1"]));
  const firstURL = frame.src;
  socket.dispatch("message", new Blob(["frame-2"]));
  assert.notEqual(frame.src, firstURL);
  assert.equal(revoked.length, 0, "previous blob URL should not be revoked before next frame loads");
  frame.dispatchEvent({ type: "load" });
  assert.deepEqual(revoked, [firstURL], "previous blob URL should be revoked once next frame loads");
});
