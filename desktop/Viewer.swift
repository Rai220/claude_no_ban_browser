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
    private var access: MacAccess?
    private var page: URL?
    private var quitting = false
    private var failed = false
    private let limit = 1_048_576

    private struct Profile: Decodable {
        let profile: String
        let country: String
        let store_id: String
        let timezone: String
        let access: String
    }
    private struct Update: Decodable {
        let profile: String
        let version: String
        let size: Int64
        let current: String
    }
    private var profiles: [Profile] = []
    private let picker = NSPopUpButton(frame: .zero)
    private let filePicker = NSPopUpButton(frame: .zero)
    private let modes = ["off", "ro", "rw"]
    private let info = NSTextField(wrappingLabelWithString: "")

    @objc private func changeProfile() {
        guard profiles.indices.contains(picker.indexOfSelectedItem) else { return }
        let row = profiles[picker.indexOfSelectedItem]
        filePicker.selectItem(at: modes.firstIndex(of: row.access) ?? 0)
        showMode()
    }

    @objc private func showMode() {
        switch filePicker.indexOfSelectedItem {
        case 2: info.stringValue = "Клиент сможет читать, изменять и удалять файлы в домашней папке Mac. Режим сохраняется для профиля."
        case 1: info.stringValue = "Вложения доступны через раздел Mac. Изменять файлы в домашней папке нельзя."
        default: info.stringValue = "В окне вложений доступны только файлы контейнера. Данные Claude у каждого профиля свои."
        }
    }

    private let choices = NSStackView()
    private let connectButton = NSButton(title: "Подключиться", target: nil, action: nil)

    private func choose(_ json: String) {
        guard let rows = try? JSONDecoder().decode([Profile].self, from: Data(json.utf8)),
              !rows.isEmpty, let stack = status.superview as? NSStackView else {
            return fail("Не удалось прочитать профили minibrowser.")
        }
        profiles = rows
        spinner.stopAnimation(nil)
        spinner.isHidden = true
        status.stringValue = "Выберите туннель minibrowser"
        status.font = .systemFont(ofSize: 22, weight: .semibold)
        picker.controlSize = .large
        picker.font = .systemFont(ofSize: 15)
        for row in rows {
            let suffix = row.country.isEmpty ? "" : "  ·  " + row.country
            picker.addItem(withTitle: row.profile + suffix + "  ·  " + row.timezone)
        }
        if let previous = UserDefaults.standard.string(forKey: "LastProfile"),
           let index = rows.firstIndex(where: { $0.store_id == previous }) {
            picker.selectItem(at: index)
        }
        picker.widthAnchor.constraint(equalToConstant: 420).isActive = true
        picker.target = self
        picker.action = #selector(changeProfile)
        filePicker.controlSize = .large
        filePicker.font = .systemFont(ofSize: 15)
        filePicker.widthAnchor.constraint(equalToConstant: 420).isActive = true
        filePicker.addItems(withTitles: ["Файлы Mac · не подключать", "Файлы Mac · только чтение", "Файлы Mac · чтение и запись"])
        filePicker.target = self
        filePicker.action = #selector(showMode)
        info.alignment = .center
        info.textColor = .secondaryLabelColor
        info.font = .systemFont(ofSize: 13)
        info.widthAnchor.constraint(equalToConstant: 420).isActive = true
        changeProfile()
        let hint = NSTextField(wrappingLabelWithString: "Вход откроется в этом же профиле minibrowser.")
        hint.alignment = .center
        hint.textColor = .secondaryLabelColor
        hint.font = .systemFont(ofSize: 13)
        hint.widthAnchor.constraint(equalToConstant: 410).isActive = true
        connectButton.controlSize = .large
        connectButton.bezelStyle = .rounded
        connectButton.target = self
        connectButton.action = #selector(connectSelected)
        connectButton.keyEquivalent = "\r"
        choices.orientation = .vertical
        choices.alignment = .centerX
        choices.spacing = 16
        [picker, hint, filePicker, info, connectButton].forEach { choices.addArrangedSubview($0) }
        stack.addArrangedSubview(choices)
        window.makeFirstResponder(picker)
    }

    @objc private func connectSelected() {
        let i = picker.indexOfSelectedItem
        guard profiles.indices.contains(i), !choices.isHidden else { return }
        let row = profiles[i]
        choices.isHidden = true
        connectButton.keyEquivalent = ""
        status.font = .systemFont(ofSize: 15, weight: .medium)
        status.stringValue = "Подключаюсь к " + row.profile + "…"
        spinner.isHidden = false
        spinner.startAnimation(nil)
        UserDefaults.standard.set(row.store_id, forKey: "LastProfile")
        send("SELECT \(row.profile) \(row.store_id) \(modes[filePicker.indexOfSelectedItem])")
    }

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
                             ("Адресная строка","l"), ("Новая вкладка","t")] {
            edit.addItem(withTitle: title, action: #selector(shortcut(_:)), keyEquivalent: key).target = self
        }
        menu.addItem(withTitle: edit.title, action: nil, keyEquivalent: "").submenu = edit
        let login = NSMenu(title: "Вход")
        profileItem.target = self
        login.addItem(profileItem)
        login.addItem(withTitle: "Как войти через браузер", action: #selector(loginHelp), keyEquivalent: "").target = self
        menu.addItem(withTitle: login.title, action: nil, keyEquivalent: "").submenu = login
        let view = NSMenu(title: "Окно")
        view.addItem(withTitle: "Закрыть окно", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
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
        access = MacAccess(main: menu, window: window) { [weak self] line in self?.send(line) }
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

    private func offerUpdate(_ json: String) {
        guard page == nil, let update = try? JSONDecoder().decode(Update.self, from: Data(json.utf8)),
              !update.profile.isEmpty, !update.version.isEmpty, update.size >= 0 else {
            return fail("Не удалось прочитать сведения о загрузке Claude Desktop.")
        }
        let first = update.current.isEmpty
        let size = update.size > 0 ? ByteCountFormatter.string(fromByteCount: update.size, countStyle: .file)
            : "размер неизвестен"
        let dialog = NSAlert()
        dialog.messageText = first
            ? "Скачать Claude Desktop \(update.version)?"
            : "Обновить Claude Desktop с \(update.current) до \(update.version)?"
        dialog.informativeText = "Загрузка через SSH-туннель профиля «\(update.profile)» (\(size)). "
            + (first ? "Для первого запуска могут также понадобиться пакеты Debian. Они скачаются через тот же SSH-туннель."
                     : "Если выбрать «Позже», запустится текущая версия.")
        dialog.addButton(withTitle: first ? "Скачать через SSH" : "Обновить")
        dialog.addButton(withTitle: first ? "Отмена" : "Позже").keyEquivalent = "\u{1b}"
        spinner.stopAnimation(nil)
        status.stringValue = first ? "Установка Claude Desktop" : "Доступно обновление Claude Desktop"
        dialog.beginSheetModal(for: window) { result in
            guard !self.quitting, !self.failed else { return }
            self.spinner.startAnimation(nil)
            self.send(result == .alertFirstButtonReturn ? "install" : "skip")
        }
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
            : "Страница входа Claude в профиле «\(fields[3])» запросила возврат в Claude Desktop. Подтвердите, если вы выбрали свой аккаунт."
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
        var arguments = ["-IB", script.path]
        let args = CommandLine.arguments
        if let pos = args.firstIndex(of: "--profile") {
            guard pos + 2 < args.count else { return fail("Профиль не указан.") }
            arguments += ["--profile", args[pos + 1], args[pos + 2]]
        }
        backend.arguments = arguments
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
                    if line.hasPrefix("CHOOSE ") { choose(String(line.dropFirst(7))) }
                    if line.hasPrefix("UPDATE ") { offerUpdate(String(line.dropFirst(7))) }
                    if line.hasPrefix("MAC-HOME ") || line.hasPrefix("TOOLS ") || line.hasPrefix("SNAPSHOT ") || line.hasPrefix("CONFIRM ") || line.hasPrefix("PROFILE ") {
                        access?.handle(line)
                    }
                    if line.hasPrefix("PROFILE ") {
                        window.title = "Claude US · " + String(line.dropFirst(8))
                        profileItem.title = "Открыть Claude в minibrowser · " + String(line.dropFirst(8))
                    }
                    if line.hasPrefix("ASK ") { ask(line) }
                    if line.hasPrefix("NOTICE ") {
                        let note = NSAlert()
                        note.alertStyle = .warning
                        note.messageText = "Claude US"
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
        if !quitting { fail("Служба запуска неожиданно завершилась. Проверьте Podman и туннель minibrowser.") }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // Closing the pipe tells the backend to finish its own container and
        // release its lease. AppKit must never wait for a main-queue reply here.
        quitting = true
        try? input.fileHandleForWriting.close()
        return .terminateNow
    }
}

let app = NSApplication.shared
let desktop = Desktop()
app.delegate = desktop
app.setActivationPolicy(.regular)
app.run()
