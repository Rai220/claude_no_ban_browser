// Подмена языков, локали, часового пояса и геопозиции. Выполняется в каждом фрейме
// до скриптов страницы. Переменная __MB_ID задаётся снаружи (см. identity.rs).
if (window.__mbSpoofed) return;
Object.defineProperty(window, "__mbSpoofed", { value: true });

const ID = __MB_ID;
const TZ = ID.timezone;
const LOCALE = ID.locale;
const LANGS = Object.freeze(ID.languages.slice());

// --- маскировка: подменённые функции выглядят как нативные ---
const nativeNames = new WeakMap();
const origFnToString = Function.prototype.toString;
function asNative(fn, name) {
  nativeNames.set(fn, name);
  try { Object.defineProperty(fn, "name", { value: name, configurable: true }); } catch (e) {}
  return fn;
}
const fnToString = asNative(function toString() {
  if (nativeNames.has(this)) return "function " + nativeNames.get(this) + "() {\n    [native code]\n}";
  return origFnToString.call(this);
}, "toString");
Object.defineProperty(Function.prototype, "toString", { value: fnToString, writable: true, configurable: true });

function patch(obj, name, impl) {
  const d = Object.getOwnPropertyDescriptor(obj, name);
  Object.defineProperty(obj, name, { value: asNative(impl, name), writable: true, enumerable: d ? d.enumerable : false, configurable: true });
}
function patchGetter(obj, name, getter) {
  const d = Object.getOwnPropertyDescriptor(obj, name) || { enumerable: true, configurable: true };
  Object.defineProperty(obj, name, { get: asNative(getter, "get " + name), set: undefined, enumerable: d.enumerable, configurable: true });
}

// --- языки ---
patchGetter(Navigator.prototype, "language", function () { return LANGS[0]; });
patchGetter(Navigator.prototype, "languages", function () { return LANGS; });

// --- часовой пояс ---
const OD = Date;
const ODP = OD.prototype;
const RealDTF = Intl.DateTimeFormat;
const odGetTime = ODP.getTime, odSetTime = ODP.setTime, odOffset = ODP.getTimezoneOffset;
const partsFmt = new RealDTF("en-US", {
  timeZone: TZ, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric",
  hour: "numeric", minute: "numeric", second: "numeric", era: "short",
});
const nameFmt = new RealDTF("en-US", { timeZone: TZ, timeZoneName: "long" });

// Смещение в минутах в стиле getTimezoneOffset (UTC − местное) для момента t.
function offsetAt(t) {
  if (!isFinite(t)) return NaN;
  const p = {};
  for (const x of partsFmt.formatToParts(new OD(t))) p[x.type] = x.value;
  let y = +p.year; if (p.era === "BC" || p.era === "B") y = 1 - y;
  const d = new OD(0);
  d.setUTCFullYear(y, +p.month - 1, +p.day);
  d.setUTCHours(+p.hour % 24, +p.minute, +p.second, 0);
  const tSec = Math.floor(t / 1000) * 1000;
  return Math.round((tSec - odGetTime.call(d)) / 60000);
}
// «Настенное» время (как UTC-миллисекунды) → настоящий момент времени.
// Как в спецификации: при неоднозначности (перевод часов назад) — более ранний момент,
// для несуществующего времени (перевод вперёд) — смещение до перехода.
function wallToTime(wall) {
  if (!isFinite(wall)) return NaN;
  const before = offsetAt(wall - 864e5), after = offsetAt(wall + 864e5);
  const valid = [before, after].filter((o) => offsetAt(wall + o * 60000) === o).map((o) => wall + o * 60000);
  return valid.length ? Math.min(...valid) : wall + before * 60000;
}
function wallOf(date) {
  const t = odGetTime.call(date);
  return t - offsetAt(t) * 60000;
}

const hasTz = /(?:[zZ]|[+-]\d{2}:?\d{2}|\bGMT\b|\bUTC\b|\bUT\b)\s*(?:\(.*\))?\s*$/;
const isoDateOnly = /^\s*[+-]?\d{4,6}(?:-\d{2}(?:-\d{2})?)?\s*$/;
function parseString(s) {
  s = String(s);
  const t = OD.parse(s);
  if (!isFinite(t) || hasTz.test(s) || isoDateOnly.test(s)) return t;
  // Строка без зоны разобрана в реальном поясе — переинтерпретируем в профильном.
  const realWall = t - odOffset.call(new OD(t)) * 60000;
  return wallToTime(realWall);
}

function FakeDate(...a) {
  if (!new.target) return new FakeDate().toString();
  let d;
  if (a.length >= 2) {
    const wall = OD.UTC(...a);
    d = new OD(wallToTime(wall));
  } else if (a.length === 1 && typeof a[0] === "string") {
    d = new OD(parseString(a[0]));
  } else {
    d = new OD(...a);
  }
  Object.setPrototypeOf(d, new.target.prototype);
  return d;
}
asNative(FakeDate, "Date");
Object.defineProperty(FakeDate, "prototype", { value: ODP, writable: false });
Object.defineProperty(FakeDate, "length", { value: 7 });
for (const k of ["UTC", "now"]) patch(FakeDate, k, OD[k]);
patch(FakeDate, "parse", function parse(s) { return parseString(s); });
Object.defineProperty(ODP, "constructor", { value: FakeDate, writable: true, configurable: true });
Object.defineProperty(window, "Date", { value: FakeDate, writable: true, configurable: true });

patch(ODP, "getTimezoneOffset", function getTimezoneOffset() { return offsetAt(odGetTime.call(this)); });

// Локальные геттеры: берём UTC-геттер от «сдвинутой» даты.
for (const f of ["FullYear", "Month", "Date", "Day", "Hours", "Minutes", "Seconds", "Milliseconds"]) {
  const utcGet = ODP["getUTC" + f];
  patch(ODP, "get" + f, function () {
    const t = odGetTime.call(this);
    if (!isFinite(t)) return NaN;
    return utcGet.call(new OD(wallOf(this)));
  });
  const utcSet = ODP["setUTC" + f];
  if (utcSet) patch(ODP, "set" + f, function (...args) {
    let t = odGetTime.call(this);
    if (!isFinite(t)) { if (f !== "FullYear") return NaN; t = wallToTime(0); }
    const shifted = new OD(t - offsetAt(t) * 60000);
    utcSet.apply(shifted, args);
    return odSetTime.call(this, wallToTime(odGetTime.call(shifted)));
  });
}
patch(ODP, "getYear", function getYear() { return this.getFullYear() - 1900; });

const pad = (n, w = 2) => String(Math.abs(n)).padStart(w, "0");
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function datePart(d) {
  const y = d.getFullYear();
  return DAYS[d.getDay()] + " " + MONS[d.getMonth()] + " " + pad(d.getDate()) + " " + (y < 0 ? "-" + pad(y, 6) : pad(y, 4));
}
function timePart(d) {
  const off = -d.getTimezoneOffset();
  const name = (nameFmt.formatToParts(new OD(odGetTime.call(d))).find((p) => p.type === "timeZoneName") || {}).value || TZ;
  return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()) +
    " GMT" + (off >= 0 ? "+" : "-") + pad(Math.floor(Math.abs(off) / 60)) + pad(Math.abs(off) % 60) + " (" + name + ")";
}
const valid = (d) => isFinite(odGetTime.call(d));
patch(ODP, "toString", function toString() { return valid(this) ? datePart(this) + " " + timePart(this) : "Invalid Date"; });
patch(ODP, "toDateString", function toDateString() { return valid(this) ? datePart(this) : "Invalid Date"; });
patch(ODP, "toTimeString", function toTimeString() { return valid(this) ? timePart(this) : "Invalid Date"; });

// --- Intl: локаль и пояс по умолчанию ---
const withTz = (o) => { o = Object.assign({}, o); if (o.timeZone === undefined) o.timeZone = TZ; return o; };
const loc = (l) => (l === undefined ? LOCALE : l);

function wrapIntl(name, fixOpts) {
  const Real = Intl[name];
  if (!Real) return;
  const Fake = function (locales, options) {
    const opts = fixOpts ? fixOpts(options) : options;
    return new Real(loc(locales), opts);
  };
  asNative(Fake, name);
  Object.defineProperty(Fake, "prototype", { value: Real.prototype, writable: false });
  patch(Fake, "supportedLocalesOf", Real.supportedLocalesOf);
  Object.defineProperty(Real.prototype, "constructor", { value: Fake, writable: true, configurable: true });
  Object.defineProperty(Intl, name, { value: Fake, writable: true, configurable: true });
}
wrapIntl("DateTimeFormat", withTz);
for (const n of ["NumberFormat", "Collator", "PluralRules", "RelativeTimeFormat", "ListFormat", "Segmenter", "DisplayNames", "DurationFormat"]) wrapIntl(n);

const odLocale = ODP.toLocaleString, odLocaleDate = ODP.toLocaleDateString, odLocaleTime = ODP.toLocaleTimeString;
patch(ODP, "toLocaleString", function toLocaleString(l, o) { return odLocale.call(this, loc(l), withTz(o)); });
patch(ODP, "toLocaleDateString", function toLocaleDateString(l, o) { return odLocaleDate.call(this, loc(l), withTz(o)); });
patch(ODP, "toLocaleTimeString", function toLocaleTimeString(l, o) { return odLocaleTime.call(this, loc(l), withTz(o)); });
const numLocale = Number.prototype.toLocaleString;
patch(Number.prototype, "toLocaleString", function toLocaleString(l, o) { return numLocale.call(this, loc(l), o); });
const strCompare = String.prototype.localeCompare;
patch(String.prototype, "localeCompare", function localeCompare(that, l, o) { return strCompare.call(this, that, loc(l), o); });

// --- геолокация ---
if (denyLocation) return;
const GEO = ID.geo;
function position() {
  const c = { latitude: GEO.latitude, longitude: GEO.longitude, accuracy: GEO.accuracy, altitude: null, altitudeAccuracy: null, heading: null, speed: null };
  return { coords: c, timestamp: OD.now() };
}
function denied() {
  return { code: 1, message: "User denied Geolocation", PERMISSION_DENIED: 1, POSITION_UNAVAILABLE: 2, TIMEOUT: 3 };
}
if (window.Geolocation) {
  let nextId = 1;
  const watches = new Map();
  patch(Geolocation.prototype, "getCurrentPosition", function getCurrentPosition(ok, err) {
    setTimeout(() => { if (GEO) ok && ok(position()); else err && err(denied()); }, 30 + Math.random() * 120);
  });
  patch(Geolocation.prototype, "watchPosition", function watchPosition(ok, err) {
    const id = nextId++;
    watches.set(id, true);
    setTimeout(() => { if (!watches.has(id)) return; if (GEO) ok && ok(position()); else err && err(denied()); }, 30 + Math.random() * 120);
    return id;
  });
  patch(Geolocation.prototype, "clearWatch", function clearWatch(id) { watches.delete(id); });
}
if (window.Permissions && Permissions.prototype.query) {
  const realQuery = Permissions.prototype.query;
  patch(Permissions.prototype, "query", function query(desc) {
    if (desc && desc.name === "geolocation") {
      return Promise.resolve({ name: "geolocation", state: GEO ? "granted" : "denied", onchange: null,
        addEventListener() {}, removeEventListener() {}, dispatchEvent() { return false; } });
    }
    return realQuery.call(this, desc);
  });
}
