#!/usr/bin/env node
// Exercise the actual profile form with a local DOM fixture and a recording IPC endpoint.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const html = fs.readFileSync(path.join(__dirname, "../src/launcher.html"), "utf8");
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const marker = Buffer.from("synthetic test input").toString("base64");
const pasted = ["-----BEGIN OPENSSH PRIVATE KEY-----", marker, "-----END OPENSSH PRIVATE KEY-----"].join("\n");
const existing = {name: "Old", country: "US", proxy: {
  kind: "ssh", host: "example.test", user: "demo", port: 22, vault_keys: ["saved"],
}};

function test(isMac) {
  const sent = [], timers = new Set();
  const flush = () => { for (const fn of [...timers]) if (timers.delete(fn)) fn(); };
  class Node {
    constructor(tag, id) {
      this.tagName = tag.toUpperCase();
      this.id = id;
      this.style = {};
      this.value = this.textContent = "";
      this.classList = {add() {}, remove() {}, toggle() {}};
    }
    addEventListener(event, fn) {
      const prop = "on" + event, old = this[prop];
      this[prop] = e => { old?.(e); fn(e); };
    }
    setAttribute(name, value) { this[name] = String(value); }
    replaceChildren(...children) { this.value = ""; this.children = children; }
    showModal() { this.open = true; }
    close() { this.open = false; this.onclose?.(); }
    append(child) { if (this.tagName === "SELECT" && !this.value) this.value = child.value; }
    focus() { document.activeElement = this; }
    click() { if (!this.disabled) this.onclick({target: this}); }
    input(value) { this.value = value; this.oninput?.({target: this}); }
  }
  const document = new Node("document");
  const tags = [...html.matchAll(/<(\w+)\b[^>]*\bid="([^"]+)"[^>]*>/g)];
  const nodes = Object.fromEntries(tags.map(([, tag, id]) => [id, new Node(tag, id)]));
  document.createElement = tag => new Node(tag);
  document.createTextNode = text => text;
  document.getElementById = id => nodes[id];
  document.querySelectorAll = cls => tags.filter(([s]) => s.match(/class="([^"]*)"/)?.[1]
    .split(" ").includes(cls.slice(1))).map(([, , id]) => nodes[id]);
  const ctx = vm.createContext({
    Node, document, ipc: {postMessage: json => sent.push(JSON.parse(json))},
    setTimeout(fn) { timers.add(fn); return fn; }, clearTimeout(fn) { timers.delete(fn); },
  });
  ctx.window = ctx;
  vm.runInContext(script.replace("window.isMac = true", "window.isMac = " + isMac), ctx);
  const {ui, openForm} = ctx;
  ui.setPresets([{name: "US", identity: {country: "US"}}]);
  const {fKeyText, fKey, fHost, fKind, fChooseKey, fKeyFile, fKeyPaste, fSave, fCancel, fCheck} = nodes;
  assert.equal(fKeyText?.tagName, "TEXTAREA", "missing key input");
  const [textarea] = tags.find(([, , id]) => id === "fKeyText");
  assert.match(textarea, /spellcheck="false"/);
  assert.match(textarea, /autocomplete="off"/);
  function action(button, command) {
    const index = sent.length;
    button.click();
    assert.equal(sent[index]?.cmd, command);
    return sent[index];
  }
  const edit = () => openForm("edit", existing);
  const paste = () => { fKeyPaste.click(); fKeyText.input(pasted); };
  const choose = () => {
    const {token} = action(fChooseKey, "chooseKey");
    assert.ok(Number.isInteger(token));
    return token;
  };

  // No replacement when editing an existing profile.
  edit();
  assert.equal(fKeyText.value, "");
  assert.deepEqual(action(fSave, "save").proxy.vault_keys, ["saved"]);
  ui.closeForm();

  // A native file chooser returns a full Unicode path, or null on cancellation.
  edit();
  const file = isMac ? "/Users/test/.ssh/мои ключи/id" : "C:\\Users\\Тест\\Мои ключи\\id";
  assert.equal(sent.at(-1).cmd, "keySource");
  ui.keySource(sent.at(-1).token, file);
  assert.equal(fKey.value, file);
  const unchanged = action(fSave, "save");
  assert.equal(unchanged.proxy.key, null);
  assert.deepEqual(unchanged.proxy.vault_keys, ["saved"]);
  ui.closeForm();
  edit();
  const delayed = sent.at(-1).token;
  fKey.input('"' + file + '"');
  ui.keySource(delayed, "stale key");
  assert.equal(action(fSave, "save").proxy.key, file);
  ui.closeForm();
  edit();
  ui.keyChosen(choose(), file);
  assert.equal(fKey.value, file);
  ui.keyChosen(choose(), null);
  assert.equal(fKey.value, file);
  const selected = action(fSave, "save");
  assert.equal(selected.proxy.key, file);
  assert.deepEqual(selected.proxy.vault_keys, []);
  assert.ok(!selected.keyText);
  ui.closeForm();

  // A response to the previous dialog cannot change a new profile.
  edit();
  const stale = choose();
  fCancel.click();
  nodes.add.click();
  ui.keyChosen(stale, file);
  assert.equal(fKey.value, "");
  nodes.fName.input("New");
  fHost.input("example.test");
  fKey.input(file);
  paste();
  fHost.input("changed.test");
  fKeyText.focus();
  const beforeEnter = sent.length;
  document.onkeydown({key: "Enter", target: fKeyText});
  assert.equal(sent.length, beforeEnter, "Enter in a key must not submit the form");
  flush();
  assert.ok(!sent.some(m => JSON.stringify(m).includes(marker)), "typing and resolution must not send a key");
  const check = action(fCheck, "check");
  ui.checkResult(check.token, true, "OK");
  const save = action(fSave, "save");
  for (const msg of [check, save]) {
    assert.equal(msg.keyText.trim(), pasted);
    assert.ok(!msg.proxy.key);
    assert.deepEqual(msg.proxy.vault_keys, []);
    assert.ok(!JSON.stringify(msg.proxy).includes(marker));
  }
  ui.closeForm();
  assert.equal(fKeyText.value, "");

  // Replacing an existing key must exclude all earlier key references.
  edit();
  paste();
  const replacement = action(fSave, "save");
  assert.deepEqual(replacement.proxy.vault_keys, []);
  assert.equal(replacement.keyText.trim(), pasted);
  ui.closeForm();

  // Pasting a full key into the path input must preserve newlines and never resolve it as a file.
  edit();
  let prevented = false;
  fKey.onpaste({
    clipboardData: {getData: type => type === "text/plain" ? pasted : ""},
    preventDefault() { prevented = true; },
  });
  assert.ok(prevented);
  assert.equal(fKey.value, "");
  assert.equal(fKeyText.value, pasted);
  flush();
  const hint = sent.at(-1);
  assert.equal(hint.cmd, "resolve");
  assert.ok(!hint.proxy.key && !hint.keyText);
  assert.deepEqual(hint.proxy.vault_keys, []);
  assert.equal(action(fSave, "save").keyText, pasted);
  ui.closeForm();

  // Some WebViews only deliver input, after stripping line breaks from a single-line path.
  edit();
  fKey.input(pasted.replaceAll("\n", ""));
  assert.equal(fKey.value, "");
  assert.equal(fKeyText.value, "");
  const beforeInvalid = sent.length;
  fCheck.click();
  fKeyText.input("x".repeat(65537));
  fSave.click();
  assert.equal(sent.length, beforeInvalid, "invalid paste must not fall back to a stored identity");
  fCancel.click();

  // Switching modes, cancelling and changing proxy types discard pending key text.
  edit();
  paste();
  fKeyFile.click();
  assert.equal(fKeyText.value, "");
  paste();
  fCancel.click();
  assert.equal(fKeyText.value, "");
  edit();
  paste();
  fKind.value = "socks5";
  fKind.onchange();
  assert.equal(fKeyText.value, "");
  const socks = action(fSave, "save");
  assert.ok(!socks.keyText && !socks.proxy.key);
  assert.deepEqual(socks.proxy.vault_keys, []);
  flush();
  for (const {cmd, keyText, ...rest} of sent) {
    if (keyText) assert.ok(cmd === "check" || cmd === "save");
    assert.ok(!JSON.stringify(rest).includes(marker), "key material outside the explicit input field");
  }

  ui.closeForm();
  const setup = fs.readFileSync(path.join(__dirname, "../server/setup.sh"), "utf8").replace(/\r\n/g, "\n");
  ui.serverScript(setup);
  nodes.serverHelp.click();
  assert.ok(nodes.guide.open && nodes.copySetup.disabled);
  nodes.serverPublic.input(pasted);
  assert.equal(nodes.serverPublic.value, "");
  assert.equal(nodes.serverCommands.value, "");
  const pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A".repeat(43);
  nodes.serverPublic.input(pub + " someone; echo UNTRUSTED");
  assert.ok(nodes.serverCommands.value.includes(pub));
  assert.ok(!nodes.serverCommands.value.includes("UNTRUSTED"));
  nodes.serverPublic.input(pub + "\nextra");
  assert.ok(nodes.copySetup.disabled);
  const generation = action(nodes.generateKey, "generateKey");
  assert.deepEqual(generation, {cmd:"generateKey"});
  assert.ok(nodes.generateKey.disabled);
  ui.keyGenerated({public_key:pub+" minibrowser", path:file}, null);
  assert.equal(nodes.serverPublic.value, pub+" minibrowser");
  assert.equal(nodes.copySetup.disabled, false);
  const commands = nodes.serverCommands.value;
  assert.ok(commands.includes(setup.trimEnd()) && !commands.includes(file));
  assert.ok(!commands.includes("PRIVATE KEY") && !commands.includes(marker));
  if (process.platform !== "win32") {
    require("node:child_process").execFileSync("bash", ["-n"], {input:commands});
  }
  nodes.guideApply.click();
  assert.equal(fKey.value, file);
  assert.equal(nodes.fUser.value, "mb-tunnel");
  assert.equal(nodes.fPort.value, "22");
  assert.equal(nodes.fKind.value, "ssh");
  fCancel.click();

  if (!isMac) {
    const current = ["ssh", "winget", "python", "wsl", "podman", "machine", "gpg", "git", "pwsh"]
      .map(id => ({id, ready:id==="winget"}));
    ui.windowsTools(false);
    action(nodes.windowsHelp, "checkWindows");
    ui.windowsStatus(current, null);
    assert.equal(nodes.windowsList.children.length, 9);
    const beforePrompt = sent.length;
    ctx.windowsConfirm("python");
    assert.ok(nodes.windowsPrompt.textContent.includes("WinGet"));
    nodes.windowsCancel.click();
    nodes.windowsAccept.click();
    assert.equal(sent.length,beforePrompt);
    ctx.windowsConfirm("wsl");
    assert.deepEqual(action(nodes.windowsAccept, "installWindows"),
      {cmd:"installWindows",component:"wsl",confirmedDirect:true});
    ui.windowsStatus(current,"Cancelled");
    assert.equal(nodes.windowsMessage.textContent,"Cancelled");
    nodes.windowsClose.click();
  }
}

test(true);
test(false);
console.log("PASS: SSH key selection, paste, IPC isolation and cancellation");
