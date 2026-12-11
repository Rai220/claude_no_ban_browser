// Делает браузер похожим на Chrome для скриптов страницы. __MB_CH задаётся в chrome.rs.
if (window.__mbChrome) return;
Object.defineProperty(window, "__mbChrome", { value: true });

const C = __MB_CH;
const nativeNames = new WeakMap();
const origToString = Function.prototype.toString;
function asNative(fn, name) {
  nativeNames.set(fn, name);
  try { Object.defineProperty(fn, "name", { value: name, configurable: true }); } catch (e) {}
  return fn;
}
// Если spoof.js уже подменил toString — встраиваемся в него, иначе ставим свой.
const fnToString = asNative(function toString() {
  if (nativeNames.has(this)) return "function " + nativeNames.get(this) + "() {\n    [native code]\n}";
  return origToString.call(this);
}, "toString");
Object.defineProperty(Function.prototype, "toString", { value: fnToString, writable: true, configurable: true });

function getter(obj, name, fn) {
  const d = Object.getOwnPropertyDescriptor(obj, name) || { enumerable: true };
  Object.defineProperty(obj, name, { get: asNative(fn, "get " + name), enumerable: d.enumerable, configurable: true });
}

getter(Navigator.prototype, "vendor", () => "Google Inc.");
getter(Navigator.prototype, "platform", () => "MacIntel");

// --- navigator.userAgentData (в Safari его нет вовсе) ---
const brands = Object.freeze([
  Object.freeze({ brand: "Google Chrome", version: C.major }),
  Object.freeze({ brand: "Chromium", version: C.major }),
  Object.freeze({ brand: "Not_A Brand", version: "24" }),
]);
const fullList = brands.map((b) => ({ brand: b.brand, version: b.brand === "Not_A Brand" ? "24.0.0.0" : C.full }));
class NavigatorUAData {
  get brands() { return brands; }
  get mobile() { return false; }
  get platform() { return "macOS"; }
  getHighEntropyValues(hints) {
    const all = {
      architecture: C.arch, bitness: "64", formFactors: ["Desktop"], fullVersionList: fullList, model: "",
      platformVersion: C.platformVersion, uaFullVersion: C.full, wow64: false,
    };
    const out = { brands, mobile: false, platform: "macOS" };
    for (const h of hints || []) if (h in all) out[h] = all[h];
    return Promise.resolve(out);
  }
  toJSON() { return { brands, mobile: false, platform: "macOS" }; }
}
for (const k of ["getHighEntropyValues", "toJSON"]) asNative(NavigatorUAData.prototype[k], k);
asNative(NavigatorUAData, "NavigatorUAData");
Object.defineProperty(NavigatorUAData.prototype, Symbol.toStringTag, { value: "NavigatorUAData" });
const uaData = new NavigatorUAData();
getter(Navigator.prototype, "userAgentData", () => uaData);
Object.defineProperty(window, "NavigatorUAData", { value: NavigatorUAData, writable: true, configurable: true });

// --- window.chrome ---
if (!window.chrome) {
  const chrome = {
    app: { isInstalled: false, InstallState: { DISABLED: "disabled", INSTALLED: "installed", NOT_INSTALLED: "not_installed" },
           RunningState: { CANNOT_RUN: "cannot_run", READY_TO_RUN: "ready_to_run", RUNNING: "running" },
           getDetails: asNative(() => null, "getDetails"), getIsInstalled: asNative(() => false, "getIsInstalled") },
    runtime: {},
    loadTimes: asNative(function () {
      const t = performance.timeOrigin / 1000;
      return { requestTime: t, startLoadTime: t, commitLoadTime: t, finishDocumentLoadTime: 0, finishLoadTime: 0,
        firstPaintTime: 0, firstPaintAfterLoadTime: 0, navigationType: "Other", wasFetchedViaSpdy: true,
        wasNpnNegotiated: true, npnNegotiatedProtocol: "h2", wasAlternateProtocolAvailable: false, connectionInfo: "h2" };
    }, "loadTimes"),
    csi: asNative(function () { return { startE: Date.now(), onloadT: Date.now(), pageT: performance.now(), tran: 15 }; }, "csi"),
  };
  Object.defineProperty(window, "chrome", { value: chrome, writable: true, configurable: true, enumerable: true });
}

// --- WebRTC: во всех фреймах, иначе iframe узнает реальный IP через STUN ---
if (C.blockRtc) {
  for (const k of ["RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel", "RTCIceCandidate", "RTCSessionDescription"]) {
    try { Object.defineProperty(window, k, { value: undefined, writable: false, configurable: false }); } catch (e) {}
  }
}

// --- явные признаки Safari ---
for (const k of ["safari", "ApplePaySession", "ApplePayError", "WebKitPlaybackTargetAvailabilityEvent"]) {
  try { delete window[k]; } catch (e) {}
  try { if (k in window) Object.defineProperty(window, k, { value: undefined, configurable: true }); } catch (e) {}
}
