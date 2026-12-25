// Во всех фреймах профиля: WebRTC может отправить STUN-запрос в обход прокси.
for (const key of ["RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel", "RTCIceCandidate", "RTCSessionDescription"]) {
  try { Object.defineProperty(window, key, { value: undefined, writable: false, configurable: false }); } catch {}
}
