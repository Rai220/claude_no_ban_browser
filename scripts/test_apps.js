#!/usr/bin/env node
// Offline toolbar tests. No downloads, user profiles or native app launches.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const html = fs.readFileSync(path.join(__dirname, "../src/ui.html"), "utf8");
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

function test(isMac) {
  const messages = [], heights = [];
  class Node {
    constructor(id, tag = "") {
      this.id = id;
      this.disabled = /\bdisabled\b/.test(tag);
      this.textContent = "";
      const classes = new Set((tag.match(/class="([^"]*)"/)?.[1] || "").split(" "));
      this.classList = {
        add: c => classes.add(c), remove: c => classes.delete(c),
        contains: c => classes.has(c), toggle: (c, on) => on ? classes.add(c) : classes.delete(c),
      };
    }
    addEventListener(event, fn) { this["on" + event] = fn; }
    setAttribute(name, value) { this[name] = String(value); }
    removeAttribute(name) { delete this[name]; }
    focus() { document.activeElement = this; }
    blur() { document.activeElement = null; }
    scrollIntoView() {}
    click() { if (!this.disabled) this.onclick(); }
    get hidden() { return this.classList.contains("hidden"); }
    getBoundingClientRect() { return {height: nodes.appsPanel.hidden ? 80 : 320}; }
  }
  const nodes = {};
  for (const [tag, id] of html.matchAll(/<\w+\b[^>]*\bid="([^"]+)"[^>]*>/g)) {
    assert.ok(!nodes[id], "duplicate id " + id);
    nodes[id] = new Node(id, tag);
  }
  const document = new Node("document");
  document.body = new Node("body");
  document.getElementById = id => nodes[id];
  document.querySelectorAll = selector => Object.values(nodes).filter(n => n.classList.contains(selector.slice(1)));
  const ctx = vm.createContext({
    Node, document, innerWidth: 1200, requestAnimationFrame: fn => fn(),
    addEventListener: (event, fn) => { ctx["on" + event] = fn; },
    ipc: {postMessage(json) {
      const m = JSON.parse(json);
      if (m.cmd === "height") heights.push(m.h);
      else messages.push(m);
    }},
  });
  ctx.window = ctx;
  vm.runInContext(script.replace("window.isMac = true", "window.isMac = " + isMac), ctx);
  const {ui} = ctx;
  const click = id => nodes[id].click();
  const escape = () => document.onkeydown({key: "Escape"});
  function expect(...expected) { assert.deepEqual(messages.splice(0), expected); }
  function status(changes = {}) {
    ui.apps({profile: "Demo", country: "US", ssh: true, ready: true, busy: "",
      desktop: false, cli: false, message: "", error: false, ...changes});
  }
  expect({cmd: "ready"});
  assert.ok(nodes.appsWindows.hidden);
  if (!isMac) {
    ui.windowsTools();
    click("appsWindows");
    expect({cmd:"windowsSetup"});
  }
  status();
  assert.ok(nodes.appsPanel.hidden);
  click("btnApps");
  expect({cmd: "appStatus"});
  assert.equal(heights.at(-1), 320);
  assert.ok(nodes.desktopInstall.disabled && nodes.cliInstall.disabled);
  assert.ok(!nodes.appsProgress.hidden);
  status();
  assert.ok(nodes.appsProgress.hidden);
  assert.match(nodes.appsProfile.textContent, /Demo/);
  assert.equal(nodes.appsMac.textContent.includes("Claude US"), isMac);

  click("desktopInstall");
  assert.match(nodes.appsQuestion.textContent, /Claude Desktop.*SSH.*Demo/);
  assert.equal(nodes.appsAccept.textContent, "Установить через SSH");
  escape();
  assert.ok(nodes.appsConfirm.hidden && !nodes.appsPanel.hidden);
  expect();
  click("desktopInstall");
  click("appsAccept");
  click("appsAccept");
  expect({cmd: "appInstall", app: "desktop"});
  status({busy: "desktop", downloaded: 25*1048576, total: 100*1048576});
  assert.equal(nodes.appsProgress.value, 25);
  assert.equal(nodes.appsBadge.textContent, "25%");
  assert.match(nodes.appsBytes.textContent, /25% · 25 из 100 МиБ/);
  status({busy: "desktop", downloaded: 16777216, total: null});
  assert.equal(nodes.appsProgress.value, undefined);
  assert.equal(nodes.appsBadge.textContent, "");
  assert.match(nodes.appsBytes.textContent, /16 МиБ/);
  status({busy: "desktop", message: "Проверка подписи"});
  assert.equal(nodes.appsBytes.textContent, "");
  assert.ok(!nodes.appsProgress.hidden && nodes.cliInstall.disabled && nodes.appsRefresh.disabled);
  assert.equal(nodes.appsMessage.textContent, "Проверка подписи");
  escape();
  status({desktop: true});
  assert.ok(nodes.appsPanel.hidden);
  assert.equal(heights.at(-1), 80);

  click("btnApps");
  status({desktop: true, cli: true, country: "AE"});
  click("desktopOpen");
  expect({cmd: "appStatus"}, {cmd: "appOpen", app: "desktop"});
  status({desktop: true, cli: true, country: "AE"});
  click("cliInstall");
  assert.equal(nodes.appsAccept.textContent, "Обновить через SSH");
  click("appsAccept");
  expect({cmd: "appInstall", app: "cli"});
  status({busy: "cli", downloaded: 100, total: 100});
  assert.equal(nodes.appsProgress.value, 100);
  status({cli: true});
  assert.equal(nodes.appsBadge.textContent, "");
  assert.ok(!nodes.cliOpen.hidden && !nodes.cliOpen.disabled);
  click("cliOpen");
  expect({cmd: "appOpen", app: "cli"});
  status({cli:true, native:true});
  click("projectOpen");
  expect();
  click("appsAccept");
  expect({cmd:"appOpen",app:"project"});
  status({cli:true,native:true});
  if (!isMac) {
    click("nativeOpen");
    expect();
    assert.match(nodes.appsQuestion.textContent,/Windows/);
    click("appsCancel");
    expect();
    click("nativeOpen");
    click("appsAccept");
    expect({cmd:"appOpen",app:"native"});
    status({cli:true,native:false});
    click("nativeInstall");
    click("appsAccept");
    expect({cmd:"appInstall",app:"native"});
  }

  // Native error messages are rendered as text. Only fixed commands cross back.
  const error = "<test>Нет Python</test>";
  status({ready: false, error: true, message: error, log:"minibrowser\ncategory=timeout"});
  assert.equal(nodes.appsLog.value, "minibrowser\ncategory=timeout");
  assert.ok(!nodes.appsReport.hidden && !nodes.appsLog.value.includes(error));
  assert.equal(nodes.appsMessage.textContent, error);
  assert.ok(nodes.cliInstall.disabled && nodes.desktopInstall.disabled);
  click("appsRefresh");
  expect({cmd: "appStatus"});
  status({ssh: false});
  assert.ok(nodes.cliInstall.disabled && nodes.desktopInstall.disabled);
  status({country: "DE", cli: true});
  assert.ok(nodes.cliOpen.disabled && nodes.cliInstall.disabled && !nodes.desktopInstall.disabled);
  click("desktopInstall");
  status({profile: "Another"});
  assert.ok(nodes.appsConfirm.hidden);
  click("appsAccept");
  expect();

  ctx.innerWidth = 480;
  ctx.onresize();
  assert.equal(heights.at(-1), 320);
  click("btnPw");
  assert.ok(nodes.appsPanel.hidden && !nodes.pwPanel.hidden);
  expect({cmd: "pw_list"});
  click("btnApps");
  expect({cmd: "appStatus"});
  status();
  click("cliInstall");
  ui.setBlocked("offline");
  click("appsAccept");
  click("btnApps");
  assert.ok(nodes.btnApps.disabled && nodes.appsPanel.hidden);
  assert.equal(heights.at(-1), -1);
  ui.setBlocked(null);
  assert.ok(!nodes.btnApps.disabled && nodes.appsPanel.hidden);
  expect();
}

test(true);
test(false);
console.log("PASS: app status, SSH confirmation, installation, updates, opening and network guards");
