// Политика действует в каждой вкладке, дочернем окне и фрейме до скриптов сайта.
const denyLocation = desktopProfile || (() => {
  const protectedHost = /(^|\.)(claude\.ai|claude\.com|anthropic\.com|claudeusercontent\.com)\.?$/i;
  const matches = value => {
    try { return protectedHost.test(new URL(value).hostname); } catch { return false; }
  };
  if (protectedHost.test(location.hostname) || matches(window.origin)) return true;
  if (window === window.top) return false;
  return Array.from(location.ancestorOrigins || []).some(matches) || matches(document.referrer);
})();

if (denyLocation) {
  const error = () => Object.freeze({
    code: 1, message: "User denied Geolocation", PERMISSION_DENIED: 1,
    POSITION_UNAVAILABLE: 2, TIMEOUT: 3,
  });
  let nextId = 1;
  const watches = new Map();
  const methods = {
    getCurrentPosition(_ok, reject) {
      if (typeof reject === "function") setTimeout(() => reject(error()), 0);
    },
    watchPosition(_ok, reject) {
      const id = nextId++;
      if (typeof reject === "function") {
        watches.set(id, setTimeout(() => { watches.delete(id); reject(error()); }, 0));
      }
      return id;
    },
    clearWatch(id) { clearTimeout(watches.get(id)); watches.delete(id); },
  };
  const lock = (object, name, value) => {
    try { Object.defineProperty(object, name, {value, configurable: false, writable: false}); }
    catch { /* Некоторые свойства WebKit доступны только на экземпляре. */ }
  };
  if (window.Geolocation) {
    for (const [name, method] of Object.entries(methods)) {
      lock(Geolocation.prototype, name, method);
    }
  }
  if ("geolocation" in navigator) {
    const disabled = Object.freeze(methods);
    lock(Navigator.prototype, "geolocation", disabled);
    lock(navigator, "geolocation", disabled);
  }
  const permissions = navigator.permissions;
  if (permissions && typeof permissions.query === "function") {
    const query = permissions.query.bind(permissions);
    function permission(desc) {
      if (desc && desc.name === "geolocation") {
        return Promise.resolve(Object.assign(new EventTarget(), {
          name: "geolocation", state: "denied", onchange: null,
        }));
      }
      return query(desc);
    }
    if (window.Permissions) lock(Permissions.prototype, "query", permission);
    lock(permissions, "query", permission);
  }
}
