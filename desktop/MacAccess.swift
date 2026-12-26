import AppKit

/// Only native menu actions can issue or revoke a grant. The web content
/// rendered by the viewer has no path to these selectors.
final class MacAccess: NSObject {
    private weak var window: NSWindow?
    private let send: (String) -> Void
    private var folder: String?
    private var candidate: String?
    private var tab = false
    private var sharedScreen = false
    private let screen: MacScreen
    private let screenItem = NSMenuItem(title: "Выбрать экран…", action: #selector(shareScreen), keyEquivalent: "")
    private var writable = false
    private var ready = false
    private var profile = ""
    private let menu = NSMenu(title: "Доступ Mac")
    private var mode = "off"
    private let homeItem = NSMenuItem(title: "Файлы Mac…", action: #selector(homeSettings), keyEquivalent: "")
    private let choose = NSMenuItem(title: "Выбрать папку…", action: #selector(selectFolder), keyEquivalent: "")
    private let tabItem = NSMenuItem(title: "Разрешить работу с вкладкой…", action: #selector(shareTab), keyEquivalent: "")
    private let revoke = NSMenuItem(title: "Отключить доступ через MCP", action: #selector(stop), keyEquivalent: ".")

    init(main: NSMenu, window: NSWindow, send: @escaping (String) -> Void) {
        self.window = window
        self.send = send
        self.screen = MacScreen(window: window, send: send)
        super.init()
        menu.autoenablesItems = false
        for item in [choose, screenItem, tabItem, revoke] { item.target = self }
        homeItem.target = self
        homeItem.isEnabled = false
        menu.addItem(homeItem)
        menu.addItem(.separator())
        menu.addItem(choose)
        menu.addItem(screenItem)
        menu.addItem(tabItem)
        menu.addItem(.separator())
        revoke.keyEquivalentModifierMask = [.command, .shift]
        menu.addItem(revoke)
        main.addItem(withTitle: menu.title, action: nil, keyEquivalent: "").submenu = menu
        update()
    }

    private func update() {
        var parts = ["Claude US"]
        if !profile.isEmpty { parts.append(profile) }
        if mode != "off" { parts.append(mode == "rw" ? "Mac · запись" : "Mac · чтение") }
        if let folder {
            parts.append(folder + (writable ? " (изменения)" : " (чтение)"))
        }
        if sharedScreen { parts.append("Экран по запросу") }
        if tab { parts.append("Вкладка разрешена") }
        window?.title = parts.joined(separator: " · ")
        choose.title = folder == nil ? "Выбрать папку для MCP…" : "Сменить папку MCP…"
        tabItem.title = tab ? "Отключить вкладку" : "Разрешить работу с вкладкой…"
        screenItem.title = sharedScreen ? "Отключить экран" : "Выбрать экран…"
        screenItem.isEnabled = ready
        choose.isEnabled = ready
        tabItem.isEnabled = ready
        revoke.isEnabled = ready && (folder != nil || tab || sharedScreen)
    }

    @objc private func homeSettings() {
        guard let window, window.attachedSheet == nil else { return }
        let prompt = NSAlert()
        prompt.messageText = "Файлы Mac · " + profile
        prompt.informativeText = """
        Режим для следующего запуска профиля. При разрешении записи все процессы клиента могут изменять и удалять файлы в домашней папке Mac без дополнительных запросов. Служебные каталоги скрыты. Настройки MCP действуют отдельно.

        Завершите это окно и откройте приложение заново, чтобы применить изменение.
        """
        prompt.addButton(withTitle: "Не подключать")
        prompt.addButton(withTitle: "Только чтение")
        prompt.addButton(withTitle: "Чтение и запись")
        prompt.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
        prompt.beginSheetModal(for: window) { result in
            let index = result.rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
            let values = ["off", "ro", "rw"]
            if values.indices.contains(index) { self.send("NEXT-HOME " + values[index]) }
        }
    }

    func handle(_ line: String) {
        if line.hasPrefix("MAC-HOME ") {
            let parts = line.split(separator: " ")
            guard parts.count == 3 else { return }
            mode = String(parts[1])
            let title = mode == "rw" ? "чтение и запись" : (mode == "ro" ? "только чтение" : "отключены")
            homeItem.title = "Файлы Mac · " + title + "…"
            homeItem.isEnabled = true
        }
        if line.hasPrefix("PROFILE ") { profile = String(line.dropFirst(8)) }
        if line.hasPrefix("SNAPSHOT ") {
            let id = String(line.dropFirst(9))
            if sharedScreen { screen.capture(id: id) }
            else { send("FRAME " + id + " cancel") }
            return
        }
        if line.hasPrefix("CONFIRM ") { confirmWrite(line); return }
        switch line {
        case "TOOLS ready": ready = true
        case "TOOLS off", "TOOLS unavailable":
            tab = false
            screen.clear()
            sharedScreen = false
            folder = nil
            candidate = nil
            if line == "TOOLS unavailable" { ready = false }
        case "TOOLS screen": sharedScreen = true
        case "TOOLS screen-off":
            sharedScreen = false
            screen.clear()
        case "TOOLS tab-off": tab = false
        case "TOOLS tab": tab = true
        case "TOOLS folder-ro", "TOOLS folder-rw":
            folder = candidate
            candidate = nil
            writable = line == "TOOLS folder-rw"
        case "TOOLS folder-off": folder = nil
        default: break
        }
        update()
    }

    @objc private func stop() { send("REVOKE") }

    @objc private func selectFolder() {
        guard ready, let window, window.attachedSheet == nil else { return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.resolvesAliases = false
        panel.message = "Выберите рабочую папку в домашнем каталоге для профиля «\(profile)»."
        panel.prompt = "Далее"
        panel.beginSheetModal(for: window) { [weak self] result in
            guard let self, result == .OK, let url = panel.url, url.isFileURL else { return }
            let alert = NSAlert()
            alert.messageText = "Дать Claude доступ к «\(url.lastPathComponent)»?"
            alert.informativeText = """
            Профиль «\(self.profile)» сможет запрашивать список и текст файлов в этой папке и её подпапках до закрытия окна. Содержимое может попасть в чат Claude. Выберите папку без конфиденциальных данных.

            В режиме изменений можно записывать файлы TXT, MD, CSV и TSV до 1 МиБ. Каждую запись нужно подтвердить отдельно. Сетевые диски и скрытые папки недоступны.
            """
            alert.addButton(withTitle: "Только чтение")
            alert.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
            alert.addButton(withTitle: "Разрешить изменения")
            alert.beginSheetModal(for: window) { answer in
                guard answer == .alertFirstButtonReturn || answer == .alertThirdButtonReturn else { return }
                let mode = answer == .alertFirstButtonReturn ? "ro" : "rw"
                self.candidate = url.lastPathComponent
                self.send("FOLDER \(mode) " + Data(url.path.utf8).base64EncodedString())
            }
        }
    }

    @objc private func shareScreen() {
        if sharedScreen { send("SCREEN-OFF") }
        else if ready { screen.choose(profile: profile) }
    }

    @objc private func shareTab() {
        guard ready, let window, window.attachedSheet == nil else { return }
        if tab { send("TAB-OFF"); return }
        let prompt = NSAlert()
        prompt.messageText = "Разрешить работу с одной вкладкой?"
        prompt.informativeText = """
        На 5 минут разрешить Claude запрашивать снимки, прокрутку и нажатия в профиле «\(profile)». В самом minibrowser отдельно разрешите нужную вкладку. Не открывайте на ней личные данные.

        Остальные окна Mac останутся недоступны. Вы можете отозвать доступ через меню «Доступ Mac».
        """
        prompt.addButton(withTitle: "Разрешить")
        prompt.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
        prompt.beginSheetModal(for: window) { result in
            if result == .alertFirstButtonReturn { self.send("TAB") }
        }
    }

    private func confirmWrite(_ line: String) {
        let parts = line.split(separator: " ")
        guard parts.count == 3 else { return }
        let answer = "WRITE \(parts[1]) "
        guard ready, let window, window.attachedSheet == nil, let folder, writable,
              let data = Data(base64Encoded: String(parts[2])),
              let path = String(data: data, encoding: .utf8) else {
            send(answer + "cancel")
            return
        }
        let alert = NSAlert()
        alert.messageText = "Разрешить запись файла?"
        alert.informativeText = "Профиль «\(profile)» просит записать файл в папке «\(folder)». Существующий текст будет заменён.\n\n\(path)"
        alert.addButton(withTitle: "Отмена")
        alert.addButton(withTitle: "Записать")
        alert.beginSheetModal(for: window) { result in
            self.send(answer + (result == .alertSecondButtonReturn ? "yes" : "cancel"))
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 53) { [weak window, weak alert] in
            guard let sheet = alert?.window, window?.attachedSheet === sheet else { return }
            window?.endSheet(sheet, returnCode: .alertFirstButtonReturn)
        }
    }
}
