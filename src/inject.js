// Скрипт, внедряемый в каждую страницу (только верхний фрейм).
// Отвечает за перехват логина/пароля при отправке формы и за автозаполнение.
(function () {
  if (window.top !== window || window.__mbInstalled) return;
  window.__mbInstalled = true;

  const post = (msg) => { try { window.ipc.postMessage(JSON.stringify(msg)); } catch (e) {} };

  const visible = (el) => !!(el && (el.offsetWidth || el.offsetHeight || el.getClientRects().length));

  function passwordFields(root) {
    return Array.from((root || document).querySelectorAll('input[type="password"]')).filter(visible);
  }

  // Поле логина — ближайшее видимое текстовое поле перед полем пароля.
  function usernameFieldFor(pw) {
    const scope = pw.form || document;
    const inputs = Array.from(scope.querySelectorAll("input")).filter(visible);
    const idx = inputs.indexOf(pw);
    for (let i = idx - 1; i >= 0; i--) {
      const t = (inputs[i].type || "text").toLowerCase();
      if (["text", "email", "tel", ""].includes(t)) return inputs[i];
    }
    return scope.querySelector('input[autocomplete="username"], input[type="email"]');
  }

  // --- перехват отправки ---
  let lastSent = "";
  function capture(scope) {
    const pw = passwordFields(scope).find((f) => f.value);
    if (!pw) return;
    const user = usernameFieldFor(pw);
    const msg = { t: "cred", u: user ? user.value : "", p: pw.value };
    const key = msg.u + "\u0000" + msg.p;
    if (key === lastSent) return;
    lastSent = key;
    post(msg);
  }

  document.addEventListener("submit", (e) => capture(e.target), true);
  document.addEventListener("click", (e) => {
    const b = e.target && e.target.closest && e.target.closest('button, input[type="submit"], [role="button"]');
    if (b) capture(b.form || document);
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && e.target && e.target.tagName === "INPUT") capture(e.target.form || document);
  }, true);

  // --- автозаполнение ---
  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(el, value); // работает и с React-контролируемыми полями
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  window.__mbFill = function (u, p) {
    const pw = passwordFields()[0];
    if (!pw || pw.value) return;
    const user = usernameFieldFor(pw);
    if (user && !user.value && u) setValue(user, u);
    setValue(pw, p);
    lastSent = u + "\u0000" + p; // не предлагать сохранить уже сохранённое
  };

  let fillRequested = false;
  function maybeRequestFill() {
    if (!fillRequested && passwordFields().length) {
      fillRequested = true;
      post({ t: "need_fill" });
    }
  }
  const start = () => {
    maybeRequestFill();
    new MutationObserver(maybeRequestFill).observe(document.documentElement, { childList: true, subtree: true });
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();

  // --- смена адреса в SPA (pushState/replaceState/popstate) ---
  const report = () => post({ t: "loc", url: location.href });
  for (const m of ["pushState", "replaceState"]) {
    const orig = history[m];
    history[m] = function () { const r = orig.apply(this, arguments); report(); return r; };
  }
  window.addEventListener("popstate", report);
  window.addEventListener("hashchange", report);
})();
