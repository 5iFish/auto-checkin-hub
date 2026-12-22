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
  assert.equal(activeFrameListeners(), 9);
  assert.equal(frame.getAttribute("draggable"), "false");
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
