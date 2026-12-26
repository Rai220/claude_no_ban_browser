// Offline WebKit check. Run from project root with swift scripts/test_geolocation.swift.
import AppKit
import WebKit

@MainActor
final class Test: NSObject, WKNavigationDelegate {
    let web: WKWebView

    override init() {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let deny = try! String(contentsOfFile: "src/deny_location.js", encoding: .utf8)
        let profile = try! String(contentsOfFile: "src/spoof.js", encoding: .utf8)
        let script = """
        (function(){
        const desktopProfile = true;
        \(deny)
        const __MB_ID={timezone:'America/New_York',languages:['en-US'],locale:'en-US',geo:null};
        \(profile)
        })();
        """
        config.userContentController.addUserScript(WKUserScript(
            source: script, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        self.web = WKWebView(frame: .zero, configuration: config)
        super.init()
        web.navigationDelegate = self
    }

    func start() {
        let page = """
        <html><meta http-equiv="Content-Security-Policy" content="default-src 'none';frame-src 'self'">
        <iframe srcdoc="<p>frame</p>"></iframe></html>
        """
        web.loadHTMLString(page, baseURL: URL(string:"https://example.invalid/")!)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.callAsyncJavaScript("""
        const result=[];
        for (const frame of [window, frames[0]]) {
            const n = frame.navigator;
            result.push(frame.Intl.DateTimeFormat().resolvedOptions().timeZone);
            result.push((await n.permissions.query({name:'geolocation'})).state);
            for (let name of ['getCurrentPosition','watchPosition']) {
                result.push(await new Promise(r=>n.geolocation[name](()=>r('unexpected'),e=>r(e.code))));
            }
        }
        return result.join(',');
        """, arguments: [:], in: nil, in: .page) { result in
            switch result {
            case .success(let value):
                print(value)
                let expected = "America/New_York,denied,1,1,America/New_York,denied,1,1"
                exit((value as? String) == expected ? 0 : 1)
            case .failure(let error):
                print(error)
                exit(2)
            }
        }
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)
    let test = Test()
    test.start()
    DispatchQueue.main.asyncAfter(deadline: .now() + 15) { exit(7) }
    withExtendedLifetime(test) { app.run() }
}
