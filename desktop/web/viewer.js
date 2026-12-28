import RFB from './core/rfb.js';

const state = document.querySelector('#state');
const notice = document.querySelector('#notice');
const canvas = document.querySelector('#canvas');
const endpoint = 'ws://' + location.host + location.pathname + 'display';
// WKWebView may report buttons=0 for a mouse-down from an accessibility tool.
// Keep the transition described by button even when the aggregate mask lags.
for (const type of ['mousedown', 'mouseup']) {
    window.addEventListener(type, e => {
        const bit = [1, 4, 2, 8, 16][e.button];
        if (!bit) return;
        const mask = type === 'mousedown' ? e.buttons | bit : e.buttons & ~bit;
        if (mask !== e.buttons) Object.defineProperty(e, 'buttons', {value:mask});
    }, true);
}
// Cmd shortcuts are handled in the native menu. Do not forward Cmd as Alt.
for (const type of ['keydown', 'keyup']) {
    window.addEventListener(type, e => {
        if (e.key === 'Meta' || e.metaKey) e.stopImmediatePropagation();
    }, true);
}
let session, copyUntil = 0, retries = 0;
function connect() {
    const rfb = session = new RFB(canvas, endpoint);
    rfb.resizeSession = true;
    rfb.scaleViewport = true;
    rfb.qualityLevel = 9;
    rfb.compressionLevel = 2;
    rfb.addEventListener('connect', () => {
        state.textContent = '';
        rfb.focus();
        retries = 0;
    });
    rfb.addEventListener('disconnect', () => {
        state.textContent = 'Восстанавливаю локальное окно…';
        if (++retries < 6) setTimeout(connect, 1200);
        else state.textContent = 'Окно недоступно. Перезапустите Claude Desktop — Окно.';
    });
    rfb.addEventListener('clipboard', (e) => {
        if (Date.now() < copyUntil) {
            copyUntil = 0;
            window.webkit?.messageHandlers?.clipboard?.postMessage(e.detail.text);
        }
    });
}
connect();
window.hostKey = (key, text) => {
    if (key === 'x' || key === 'c') copyUntil = Date.now() + 2000;
    const send = () => {
        session.sendKey(0xffe3, 'ControlLeft', true);
        session.sendKey(key.charCodeAt(0), 'Key' + key.toUpperCase());
        session.sendKey(0xffe3, 'ControlLeft', false);
    };
    if (key === 'v') {
        session.clipboardPasteFrom(text);
        setTimeout(send, 90);
    } else send();
};
setInterval(async () => {
    try {
        const state = await (await fetch('status', {cache: 'no-store'})).text();
        notice.textContent = state === 'ready' ? '' : 'Нет связи с SSH-сервером. Соединения с Claude заблокированы.';
    } catch {
        notice.textContent = 'Связь с локальной службой прервана';
    }
}, 2000);
