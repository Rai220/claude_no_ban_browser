import AppKit
import ScreenCaptureKit

/// The system picker, not a guest command, selects the shared display.
/// Each snapshot is held in memory until the user accepts or discards the preview.
final class MacScreen: NSObject, SCContentSharingPickerObserver {
    private weak var window: NSWindow?
    private let send: (String) -> Void
    private let picker = SCContentSharingPicker.shared
    private var filter: SCContentFilter?
    private var generation = UUID()
    private var activeRequest: String?
    private var picking = false
    private var profile = ""
    private weak var preview: NSWindow?

    init(window: NSWindow, send: @escaping (String) -> Void) {
        self.window = window
        self.send = send
        super.init()
        picker.add(self)
    }

    deinit { picker.remove(self) }

    func choose(profile: String) {
        guard !picking, let window, window.attachedSheet == nil else { return }
        self.profile = profile
        let alert = NSAlert()
        alert.messageText = "Выбрать экран для Claude?"
        alert.informativeText = """
        macOS предложит выбрать экран. В течение пяти минут Claude в профиле «\(profile)» сможет запрашивать снимки. Перед передачей каждого снимка вы увидите его и сможете отменить отправку.

        Закройте окна с личными данными. Запись звука и непрерывная трансляция не используются.
        """
        alert.addButton(withTitle: "Выбрать экран…")
        alert.addButton(withTitle: "Отмена").keyEquivalent = "\u{1b}"
        alert.beginSheetModal(for: window) { result in
            guard result == .alertFirstButtonReturn else { return }
            var cfg = SCContentSharingPickerConfiguration()
            cfg.allowedPickerModes = [.singleDisplay]
            self.picker.defaultConfiguration = cfg
            self.picking = true
            self.picker.isActive = true
            self.picker.present(using: .display)
        }
    }

    func clear() {
        generation = UUID()
        picking = false
        filter = nil
        activeRequest = nil
        if let preview, window?.attachedSheet === preview {
            window?.endSheet(preview, returnCode: .alertFirstButtonReturn)
        }
        picker.isActive = false
    }

    func contentSharingPicker(_ picker: SCContentSharingPicker, didCancelFor stream: SCStream?) {
        DispatchQueue.main.async { self.picking = false }
    }
    func contentSharingPicker(_ picker: SCContentSharingPicker, didUpdateWith filter: SCContentFilter, for stream: SCStream?) {
        DispatchQueue.main.async {
            guard self.picking else { return }
            self.picking = false
            self.filter = filter
            self.send("SCREEN")
        }
    }
    func contentSharingPickerStartDidFailWithError(_ error: Error) {
        DispatchQueue.main.async {
            self.clear()
            self.problem("macOS не разрешила выбрать экран. Проверьте доступ к записи экрана для Claude US.")
        }
    }

    private func problem(_ text: String) {
        guard let window, window.attachedSheet == nil else { return }
        let note = NSAlert()
        note.messageText = "Экран Mac"
        note.informativeText = text
        note.beginSheetModal(for: window) { _ in }
    }

    func capture(id: String) {
        guard let filter, let window, window.attachedSheet == nil, activeRequest == nil else {
            send("FRAME " + id + " cancel")
            return
        }
        let size = filter.contentRect.size
        guard size.width > 0, size.height > 0 else { send("FRAME " + id + " cancel"); return }
        let ratio = min(1, 1440 / max(size.width, size.height))
        let cfg = SCStreamConfiguration()
        cfg.width = max(1, Int(size.width * ratio))
        cfg.height = max(1, Int(size.height * ratio))
        cfg.showsCursor = false
        cfg.capturesAudio = false
        let stamp = generation
        activeRequest = id
        DispatchQueue.main.asyncAfter(deadline: .now() + 53) { [weak self] in
            guard let self, self.activeRequest == id else { return }
            self.activeRequest = nil
            if let sheet = self.preview, self.window?.attachedSheet === sheet {
                self.window?.endSheet(sheet, returnCode: .alertFirstButtonReturn)
            }
            self.send("FRAME " + id + " cancel")
        }
        SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg) { image, _ in
            DispatchQueue.main.async {
                guard self.generation == stamp, self.activeRequest == id else { return }
                guard let image, window.attachedSheet == nil,
                      let data = NSBitmapImageRep(cgImage: image).representation(using: .jpeg, properties: [.compressionFactor: 0.87]),
                      data.count < 4_000_000 else {
                    self.activeRequest = nil
                    self.send("FRAME " + id + " cancel")
                    self.problem("Не удалось получить снимок. Выберите экран заново.")
                    return
                }
                let note = NSAlert()
                note.messageText = "Передать этот снимок Claude?"
                note.informativeText = "Профиль «\(self.profile)». В чат попадёт весь снимок, включая текст в других окнах."
                let width = min(780, (window.screen?.visibleFrame.width ?? 1100) * 0.65)
                let height = min(480, (window.screen?.visibleFrame.height ?? 800) * 0.53)
                let view = NSImageView(frame: NSRect(x: 0, y: 0, width: width, height: height))
                view.imageScaling = .scaleProportionallyUpOrDown
                view.image = NSImage(cgImage: image, size: NSSize(width: image.width, height: image.height))
                note.accessoryView = view
                note.addButton(withTitle: "Отмена")
                note.addButton(withTitle: "Передать")
                self.preview = note.window
                NSApp.activate(ignoringOtherApps: true)
                window.makeKeyAndOrderFront(nil)
                note.beginSheetModal(for: window) { result in
                    guard self.activeRequest == id, self.generation == stamp else { return }
                    self.activeRequest = nil
                    let payload = result == .alertSecondButtonReturn ? data.base64EncodedString() : "cancel"
                    self.send("FRAME " + id + " " + payload)
                }
            }
        }
    }
}
