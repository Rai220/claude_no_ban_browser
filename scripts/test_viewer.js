#!/usr/bin/env node
// Exercise the noVNC adapter without a session, network, or system clipboard.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const source = fs.readFileSync(path.join(__dirname, "../desktop/web/viewer.js"), "utf8")
    .replace(/^import .*;$/gm, "");

for (const desktopScale of [1, 2]) {
    const canvas = { clientWidth: 1200, clientHeight: 820 };
    const events = {};
    const window = { desktopScale, addEventListener() {} };
    let session, advertised;
    const encodings = {
        encodingJPEG: 21, encodingH264: 50, pseudoEncodingQualityLevel0: -32, pseudoEncodingQualityLevel9: -23,
    };
    class RFB {
        static messages = { clientEncodings(_, list) { advertised = list; } };
        constructor() { session = this; }
        _screenSize() { return { w: canvas.clientWidth, h: canvas.clientHeight }; }
        _requestRemoteResize() { this.requested = this._screenSize(); }
        addEventListener(name, handler) { events[name] = handler; }
        focus() {}
    }
    vm.runInNewContext(source, {
        document: {querySelector: () => canvas}, window, location: {host:"localhost", pathname:"/"},
        RFB, encodings, setInterval() {},
    });
    events.connect();
    assert.ok(session.scaleViewport && session.resizeSession);
    for (const [w, h] of [[1200, 820], [965, 673], [640, 450]]) {
        canvas.clientWidth = w;
        canvas.clientHeight = h;
        session._requestRemoteResize();
        assert.deepEqual({...session.requested}, {w: w * desktopScale, h: h * desktopScale});
        assert.deepEqual({...session._screenSize()}, {w, h});
    }
    canvas.clientWidth = 0;
    session.requested = null;
    session._requestRemoteResize();
    assert.equal(session.requested, null);
    RFB.messages.clientEncodings(null, [1, 50, 7, 16, 21, 0, -32, -26, -23, -254, -308, -239]);
    assert.deepEqual(advertised, [1, 7, 16, 0, -254, -308, -239]);
}
console.log("PASS: Desktop sizing (1x, 2x, resize, hidden window) and lossless encodings");
