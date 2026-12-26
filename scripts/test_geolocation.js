#!/usr/bin/env node
// Offline DOM fixtures. No network, profile files, or real location APIs.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const read = name => fs.readFileSync(path.join(__dirname, "../src", name), "utf8");
const block = read("deny_location.js"), identity = read("spoof.js");

async function check(host, desktop, preset, expected, ancestor = null) {
  const test = vm.createContext({URL, EventTarget, clearTimeout, setTimeout, host, ancestor});
  vm.runInContext(`
    var calls = 0;
    var window = globalThis, top = ancestor ? {} : window, document = {referrer:""};
    var location = {hostname:host, ancestorOrigins:ancestor ? [ancestor] : []};
    var origin = "https://" + host;
    var Geolocation = class Geolocation {
      getCurrentPosition(ok) { calls++; ok({}); }
      watchPosition(ok) { calls++; ok({}); return 77; }
      clearWatch() {}
    };
    var Permissions = class Permissions {
      async query() { return {state:"prompt"}; }
    };
    var Navigator = class Navigator {
      get geolocation() { return this.native; }
      constructor() { this.native = new Geolocation(); this.permissions = new Permissions(); }
    };
    var navigator = new Navigator();
  `, test);
  const config = {languages:["en-US","en"], locale:"en-US", timezone:"America/New_York",
    geo:desktop ? null : {latitude:10,longitude:20,accuracy:10}};
  vm.runInContext(`(function(){const desktopProfile=${desktop};
    ${block}
    ${preset ? "const __MB_ID=" + JSON.stringify(config) + ";\n" + identity : ""}
  })();`, test);
  const result = await vm.runInContext(`(async () => {
    const geo = navigator.geolocation;
    const get = method => new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error("missing geolocation callback")), 500);
      geo[method](p => { clearTimeout(timer); resolve(p.coords ? "granted" : "prompt"); },
        e => { clearTimeout(timer); resolve(e.code === 1 ? "denied" : "error"); });
    });
    return [(await navigator.permissions.query({name:"geolocation"})).state,
      await get("getCurrentPosition"), await get("watchPosition"),
      (await navigator.permissions.query({name:"camera"})).state,
      calls, Intl.DateTimeFormat().resolvedOptions().timeZone];
  })()`, test);
  assert.deepEqual(Array.from(result).slice(0, 5), [expected, expected, expected, "prompt", expected === "prompt" ? 2 : 0]);
  if (preset) assert.equal(result[5], config.timezone);
}

(async () => {
  for (const preset of [false, true]) {
    await check("example.test", true, preset, "denied");
    await check("accounts.google.com", true, preset, "denied");
    await check("a.claude.ai", false, preset, "denied");
    await check("claude.com", false, preset, "denied");
    await check("www.anthropic.com.", false, preset, "denied");
    await check("frame.test", false, preset, "denied", "https://claude.ai");
    await check("claude.ai.example.test", false, preset, preset ? "granted" : "prompt");
  }
  console.log("PASS: desktop, identity-free, auth, iframe and ordinary profiles, timezone unchanged");
})().catch(err => { console.error(err); process.exitCode = 1; });
