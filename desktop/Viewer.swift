import AppKit
import WebKit

// The backend owns the tunnel and the isolated desktop. Its stdin is the lifetime signal.
final class Desktop: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    private let backend = Process()
    private let input = Pipe()
    private let profileItem = NSMenuItem(title: "Открыть Claude в minibrowser", action: #selector(openProfile), keyEquivalent: "")
    private let status = NSTextField(wrappingLabelWithString: "Запускаю Claude US…")
    private let spinner = NSProgressIndicator()
    private var window: NSWindow!
    private var web: WKWebView?
    private var page: URL?
    private var quitting = false
    private var failed = false
    private let limit = 1_048_576

    func applicationDidFinishLaunching(_ notification: Notification) {
        let name = "Claude US"
        let menu = NSMenu()
        let app = NSMenu(title: name)
        app.addItem(withTitle: "Скрыть " + name, action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "Завершить " + name, action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(withTitle: app.title, action: nil, keyEquivalent: "").submenu = app
        let edit = NSMenu(title: "Правка")
        for (title, key) in [("Отменить","z"), ("Повторить","y"), ("Вырезать","x"), ("Копировать","c"),
                             ("Вставить","v"), ("Выбрать всё","a"), ("Найти","f"), ("Обновить","r"),
                             ("Адресная строка","l"), ("Новая вкладка","t"), ("Закрыть вкладку","w")] {
            edit.addItem(withTitle: title, action: #selector(shortcut(_:)), keyEquivalent: key).target = self
        }
        menu.addItem(withTitle: edit.title, action: nil, keyEquivalent: "").submenu = edit
        let login = NSMenu(title: "Вход")
        profileItem.target = self
        login.addItem(profileItem)
        login.addItem(withTitle: "Как войти через браузер", action: #selector(loginHelp), keyEquivalent: "").target = self
        menu.addItem(withTitle: login.title, action: nil, keyEquivalent: "").submenu = login
        let view = NSMenu(title: "Окно")
        view.addItem(withTitle: "Свернуть", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        view.addItem(withTitle: "Во весь экран", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f")
            .keyEquivalentModifierMask = [.control, .command]
        menu.addItem(withTitle: view.title, action: nil, keyEquivalent: "").submenu = view
        NSApp.mainMenu = menu
        NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            let modifiers = event.modifierFlags.intersection([.command, .control, .option, .shift])
            guard modifiers == .command, let self, self.window?.isKeyWindow == true,
                  let key = event.charactersIgnoringModifiers?.lowercased() else { return event }
            if key == "q" { NSApp.terminate(nil); return nil }
            if let item = edit.items.first(where: { $0.keyEquivalent == key }) {
                self.shortcut(item)
                return nil
            }
            return event
        }
        let screen = NSScreen.main?.visibleFrame.size ?? NSSize(width: 1280, height: 900)
        let rect = NSRect(x: 0, y: 0, width: min(1200, screen.width - 50), height: min(820, screen.height - 65))
        window = NSWindow(contentRect: rect, styleMask: [.titled,.closable,.miniaturizable,.resizable],
                          backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.title = name
        window.delegate = self
        window.contentMinSize = NSSize(width: 640, height: 450)
        window.center()
        window.setFrameAutosaveName("ClaudeUS")
        let content = window.contentView!
        spinner.style = .spinning
        spinner.startAnimation(nil)
        status.alignment = .center
        status.font = .systemFont(ofSize: 15, weight: .medium)
        let stack = NSStackView(views: [spinner, status])
        stack.orientation = .vertical
        stack.spacing = 18
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([stack.centerYAnchor.constraint(equalTo: content.centerYAnchor),
            stack.centerXAnchor.constraint(equalTo: content.centerXAnchor), status.widthAnchor.constraint(equalToConstant: 540)])
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        start()
    }

    private func send(_ line: String) {
        guard backend.isRunning, !quitting, !failed else { return }
        try? input.fileHandleForWriting.write(contentsOf: Data((line + "\n").utf8))
    }

    @objc private func openProfile() {
        guard web != nil else { return }
        send("PROFILE")
    }

    @objc private func loginHelp() {
        let dialog = NSAlert()
        dialog.messageText = "Вход через minibrowser"
        dialog.informativeText = """
        Нажмите Continue with Google в Claude Desktop. Когда клиент запросит внешний браузер, выберите «Открыть в minibrowser». Проверьте аккаунт в выбранном профиле и подтвердите возврат, если сайт его предложит.

        Если вход остаётся внутри приложения, выберите Continue with email. Откройте ссылку из письма в minibrowser и введите полученный код в Claude Desktop. Открытие профиля само по себе не переносит вход.
        """
        dialog.addButton(withTitle: "Понятно")
        dialog.beginSheetModal(for: window)
    }

    private func ask(_ line: String) {
        let fields = line.split(separator: " ").map(String.init)
        guard fields.count == 5 else { return }
        let id = fields[1], login = fields[2] == "login"
        guard window.attachedSheet == nil, !quitting else {
            send("ANSWER \(id) cancel")
            return
        }
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        let dialog = NSAlert()
        dialog.messageText = login ? "Открыть вход в minibrowser?" : "Вернуться в Claude US?"
        dialog.informativeText = login
            ? "Claude Desktop запрашивает вход на \(fields[4]). Вкладка откроется в профиле «\(fields[3])». Продолжайте, только если вы сами начали вход."
            : "Страница входа Claude в профиле «\(fields[3])» запросил возврат в Claude Desktop. Подтвердите, если вы выбрали свой аккаунт."
        dialog.addButton(withTitle: login ? "Открыть в minibrowser" : "Вернуться в Claude US")
        dialog.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
        if login { dialog.addButton(withTitle: "Открыть в контейнере") }
        dialog.beginSheetModal(for: window) { result in
            let choice = result == .alertFirstButtonReturn ? "yes" :
                (login && result == .alertThirdButtonReturn ? "local" : "cancel")
            self.send("ANSWER \(id) \(choice)")
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 78) { [weak self, weak dialog] in
            guard let sheet = dialog?.window, self?.window.attachedSheet === sheet else { return }
            self?.window.endSheet(sheet, returnCode: .alertSecondButtonReturn)
        }
    }

    private func start() {
        guard let script = Bundle.main.url(forResource: "desktop", withExtension: "py") else {
            return fail("В приложении отсутствует desktop.py.")
        }
        let output = Pipe()
        backend.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        backend.arguments = ["-IB", script.path]
        backend.currentDirectoryURL = FileManager.default.homeDirectoryForCurrentUser
        backend.standardInput = input
        backend.standardOutput = output
        backend.standardError = FileHandle.nullDevice
        backend.terminationHandler = { _ in
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { self.stopped() }
        }
        do { try backend.run() } catch { return fail("Не удалось запустить Python 3.") }
        Task { @MainActor in
            do {
                for try await line in output.fileHandleForReading.bytes.lines {
                    if quitting || failed { break }
                    if line == "EXIT" { NSApp.terminate(nil); break }
                    if line.hasPrefix("STATUS ") { status.stringValue = String(line.dropFirst(7)) }
                    if line.hasPrefix("ERROR ") { fail(String(line.dropFirst(6))) }
                    if line.hasPrefix("PROFILE ") {
                        profileItem.title = "Открыть Claude в minibrowser · " + String(line.dropFirst(8))
                    }
                    if line.hasPrefix("ASK ") { ask(line) }
                    if line.hasPrefix("NOTICE "), window.attachedSheet == nil {
                        let note = NSAlert()
                        note.messageText = "minibrowser"
                        note.informativeText = String(line.dropFirst(7))
                        note.beginSheetModal(for: window) { _ in }
                    }
                    if line == "RETURNED" { window.makeKeyAndOrderFront(nil) }
                    if line.hasPrefix("URL "), page == nil { connect(String(line.dropFirst(4))) }
                }
            } catch { fail("Потеряно соединение со службой запуска.") }
        }
    }

    private func connect(_ address: String) {
        guard let url = URL(string: address), url.scheme == "http", url.host == "127.0.0.1",
              let port = url.port, (1...65535).contains(port), url.user == nil, url.password == nil,
              url.path.count > 1 else { return fail("Служба вернула недопустимый локальный адрес.") }
        page = url
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: "clipboard")
        // Permit WebSocket and HTTP resources on this port only, regardless of page content.
        let rules = #"""
        [{"trigger":{"url-filter":"^[a-z]+://"},"action":{"type":"block"}},
         {"trigger":{"url-filter":"^http://127\\.0\\.0\\.1:\#(port)/"},"action":{"type":"ignore-previous-rules"}},
         {"trigger":{"url-filter":"^ws://127\\.0\\.0\\.1:\#(port)/"},"action":{"type":"ignore-previous-rules"}}]
        """#
        WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "ClaudeUSLocal", encodedContentRuleList: rules) { list, _ in
            guard !self.quitting, !self.failed else { return }
            guard let list else { return self.fail("Не удалось ограничить доступ окна к сети.") }
            config.userContentController.add(list)
            let web = WKWebView(frame: self.window.contentView!.bounds, configuration: config)
            web.navigationDelegate = self
            web.autoresizingMask = [.width, .height]
            self.web = web
            web.load(URLRequest(url: url))
        }
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(action.targetFrame?.isMainFrame == true && action.request.url == page ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard !quitting, !failed, webView.url == page else { return }
        spinner.stopAnimation(nil)
        window.contentView = webView
        window.makeFirstResponder(webView)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        fail("Не удалось открыть локальное окно Claude.")
    }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        fail("Связь с локальным окном Claude прервана.")
    }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        fail("Процесс окна завершился. Запустите Claude US заново.")
    }

    @objc private func shortcut(_ sender: NSMenuItem) {
        guard let web, web.url == page, !failed, !quitting else { return }
        var args: [String: Any] = ["key": sender.keyEquivalent]
        if sender.keyEquivalent == "v" {
            guard let text = NSPasteboard.general.string(forType: .string), text.utf8.count <= limit else {
                NSSound.beep(); return
            }
            args["text"] = text
        }
        web.callAsyncJavaScript("window.hostKey(key, typeof text === 'string' ? text : undefined)",
                                arguments: args, in: nil, in: .page, completionHandler: nil)
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard !quitting, !failed, let page, message.name == "clipboard", message.webView === web,
              message.frameInfo.isMainFrame, message.frameInfo.request.url == page, web?.url == page,
              let text = message.body as? String, text.utf8.count <= limit else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private func fail(_ message: String) {
        guard !failed, !quitting else { return }
        failed = true
        spinner.stopAnimation(nil)
        status.stringValue = "Запуск остановлен"
        try? input.fileHandleForWriting.close()
        let alert = NSAlert()
        alert.messageText = "Claude US"
        alert.informativeText = message
        alert.addButton(withTitle: "Закрыть")
        alert.beginSheetModal(for: window) { _ in NSApp.terminate(nil) }
    }

    private func stopped() {
        if quitting { NSApp.reply(toApplicationShouldTerminate: true) }
        else { fail("Служба запуска неожиданно завершилась. Проверьте Podman и SSH-туннель.") }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if quitting { return .terminateLater }
        quitting = true
        try? input.fileHandleForWriting.close()
        guard backend.isRunning else { return .terminateNow }
        window.orderOut(nil)
        DispatchQueue.main.asyncAfter(deadline: .now() + 12) {
            if self.backend.isRunning { self.backend.terminate() }
        }
        return .terminateLater
    }
}

let app = NSApplication.shared
let desktop = Desktop()
app.delegate = desktop
app.setActivationPolicy(.regular)
app.run()
