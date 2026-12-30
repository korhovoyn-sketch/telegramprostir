import UIKit
import WebKit

// Хост повторює вебвʼю Telegram iOS РІВНО в тому, що стосується клавіатури. Джерела:
//   submodules/WebUI/Sources/WebAppController.swift — containerLayoutUpdated (рамка вебвʼю,
//     затримка 0.4 с, viewport_changed одразу, scrollToActiveElement)
//   submodules/WebUI/Sources/WebAppWebView.swift — зняті спостерігачі клавіатури, inputAccessoryView
//   submodules/Display/Source/WindowContent.swift — висота й тривалість із keyboardWillChangeFrame
//   submodules/Display/Source/CAAnimationUtils.swift, UIKitUtils.m — пружина руху рамки
// Нічого від себе: якщо тут щось «покращити», установка перевірятиме не той клієнт.

private let base = "http://localhost:3000"
private func epochMs() -> Double { Date().timeIntervalSince1970 * 1000 }
private func f1(_ v: CGFloat) -> String { String(format: "%.1f", Double(v)) }

// MARK: - Журнал (рядки йдуть на мок-сервер, звідти — у лог завдання)

final class Log {
    static let shared = Log()
    private var lines: [String] = []
    private var timer: Timer?
    func start() {
        timer = Timer.scheduledTimer(withTimeInterval: 0.3, repeats: true) { _ in Log.shared.flush() }
    }
    func add(_ kind: String, _ s: String) { lines.append(String(format: "%.1f %@ %@", epochMs(), kind, s)) }
    func flush() {
        guard !lines.isEmpty else { return }
        let body = lines.joined(separator: "\n") + "\n"
        lines.removeAll()
        var r = URLRequest(url: URL(string: base + "/__log")!)
        r.httpMethod = "POST"
        r.httpBody = body.data(using: .utf8)
        URLSession.shared.dataTask(with: r).resume()
    }
}

// MARK: - Машинний годинник у кадрі: 20 клітинок = мс/8 за модулем 2^20 (для зіставлення відео з журналом)

final class BitsView: UIView {
    static let count = 20
    private let cells: [CALayer] = (0..<BitsView.count).map { _ in CALayer() }
    override init(frame: CGRect) {
        super.init(frame: frame)
        for c in cells { layer.addSublayer(c) }
    }
    required init?(coder: NSCoder) { fatalError() }
    override func layoutSubviews() {
        super.layoutSubviews()
        let w = bounds.width / CGFloat(BitsView.count)
        for (i, c) in cells.enumerated() { c.frame = CGRect(x: CGFloat(i) * w, y: 0, width: w, height: bounds.height) }
    }
    func show(_ ms: Double) {
        let v = UInt64(ms / 8) & ((1 << UInt64(BitsView.count)) - 1)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        for (i, c) in cells.enumerated() {
            let on = (v >> UInt64(BitsView.count - 1 - i)) & 1 == 1
            c.backgroundColor = (on ? UIColor.white : UIColor(white: 0.12, alpha: 1)).cgColor
        }
        CATransaction.commit()
    }
}

// MARK: - Рух рамки, як ContainedViewLayoutTransition

private func springAnimation(_ keyPath: String, from: Any, to: Any, duration: Double) -> CAAnimation {
    let a = CASpringAnimation(keyPath: keyPath)
    if #available(iOS 26.0, *) {
        a.mass = 1; a.stiffness = 555.027; a.damping = 47.118
        a.duration = duration
        a.allowsOverdamping = false
    } else {
        a.mass = 3; a.stiffness = 1000; a.damping = 500
        a.duration = 0.5
    }
    a.timingFunction = CAMediaTimingFunction(name: .linear)
    a.fromValue = from
    a.toValue = to
    a.isRemovedOnCompletion = true
    a.fillMode = .forwards
    a.speed = Float(a.duration / max(duration, 0.001))
    return a
}

private func updateFrame(_ view: UIView, _ frame: CGRect, duration: Double) {
    if view.frame == frame { return }
    let from = view.frame
    view.frame = frame
    guard duration > 0 else { return }
    let l = view.layer
    l.add(springAnimation("position", from: NSValue(cgPoint: CGPoint(x: from.midX, y: from.midY)),
                          to: NSValue(cgPoint: CGPoint(x: frame.midX, y: frame.midY)), duration: duration), forKey: "position")
    l.add(springAnimation("bounds", from: NSValue(cgRect: CGRect(origin: l.bounds.origin, size: from.size)),
                          to: NSValue(cgRect: CGRect(origin: l.bounds.origin, size: frame.size)), duration: duration), forKey: "bounds")
}

// MARK: - Вебвʼю (WebAppWebView)

final class TgWebView: WKWebView {
    var customInsets: UIEdgeInsets = .zero {
        didSet { if customInsets != oldValue { setNeedsLayout() } }
    }
    override var safeAreaInsets: UIEdgeInsets { customInsets }
    override var inputAccessoryView: UIView? { nil }

    override func didMoveToSuperview() {
        super.didMoveToSuperview()
        let c = NotificationCenter.default
        c.removeObserver(self, name: UIResponder.keyboardWillChangeFrameNotification, object: nil)
        c.removeObserver(self, name: UIResponder.keyboardWillShowNotification, object: nil)
        c.removeObserver(self, name: UIResponder.keyboardWillHideNotification, object: nil)
    }

    func sendEvent(_ name: String, _ data: String?) {
        let js = "window.TelegramGameProxy && window.TelegramGameProxy.receiveEvent && window.TelegramGameProxy.receiveEvent(\"\(name)\", \(data ?? "null"))"
        evaluateJavaScript(js, completionHandler: { _, _ in })
    }

    func updateMetrics(height: CGFloat) {
        sendEvent("viewport_changed", "{height:\(height), is_expanded:true, is_state_stable:true}")
        sendEvent("safe_area_changed", "{top:\(customInsets.top), bottom:\(customInsets.bottom), left:\(customInsets.left), right:\(customInsets.right)}")
    }

    func scrollToActiveElement(duration: Double) {
        let js = """
        (function(){ var el = document.activeElement; var r = el.getBoundingClientRect(); return r.top + window.scrollY; })();
        """
        evaluateJavaScript(js) { result, _ in
            guard let y = result as? CGFloat else { return }
            DispatchQueue.main.async {
                let convertedY = y - self.scrollView.contentOffset.y
                let viewportHeight = self.frame.height
                if convertedY < 0 || (convertedY + 44) > viewportHeight {
                    let target = convertedY < 0 ? max(0, y - 36) : max(0, y + 60 - viewportHeight)
                    Log.shared.add("TGSCROLL", "activeY=\(f1(y)) vh=\(f1(viewportHeight)) → contentOffset=\(f1(target))")
                    UIView.animate(withDuration: duration, delay: 0, options: [.curveEaseInOut], animations: {
                        self.scrollView.contentOffset = CGPoint(x: 0, y: target)
                    })
                } else {
                    Log.shared.add("TGSCROLL", "activeY=\(f1(y)) vh=\(f1(viewportHeight)) → не треба")
                }
            }
        }
    }

    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        let r = super.hitTest(point, with: event)
        if let e = event, e.type == .touches { Log.shared.add("TOUCH", "x=\(f1(point.x)) y=\(f1(point.y))") }
        return r
    }
}

// MARK: - Контейнер (WebAppController)

final class HostController: UIViewController, WKScriptMessageHandler, WKNavigationDelegate {
    private let background = UIView()      // backgroundNode — те, що видно під клавіатурою
    private let header = UIView()
    private let titleLabel = UILabel()
    private let bits = BitsView()
    private var web: TgWebView!
    private var inputHeight: CGFloat = 0
    private var previousInputHeight: CGFloat? = nil
    private var storage: [String: String] = [:]
    private var link: CADisplayLink?
    private var tick = 0
    private var jsPending = false
    private var lastNative = ""
    private var lastSample = ""

    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }
    /// Шапка аркуша Telegram: на iPhone 390×844 вебвʼю починається на 125 (47 + 78).
    private var topInset: CGFloat { (view.window?.safeAreaInsets.top ?? view.safeAreaInsets.top) + 78 }
    private var bottomSafe: CGFloat { view.window?.safeAreaInsets.bottom ?? view.safeAreaInsets.bottom }

    override func viewDidLoad() {
        super.viewDidLoad()
        Log.shared.start()
        view.backgroundColor = .black
        background.backgroundColor = UIColor(red: 6/255, green: 5/255, blue: 14/255, alpha: 1)
        header.backgroundColor = UIColor(red: 6/255, green: 5/255, blue: 14/255, alpha: 1)
        titleLabel.text = "Prostirbot"
        titleLabel.textColor = .white
        titleLabel.font = .systemFont(ofSize: 15, weight: .semibold)
        titleLabel.textAlignment = .center

        let conf = WKWebViewConfiguration()
        let ucc = WKUserContentController()
        ucc.add(self, name: "performAction")
        ucc.addUserScript(WKUserScript(source: Self.proxyScript + Self.seedScript + Self.traceScript, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        let plan = ProcessInfo.processInfo.environment["KB_NAV"] ?? ""
        let planJson = (try? JSONSerialization.data(withJSONObject: plan.split(separator: "|").map(String.init))).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
        ucc.addUserScript(WKUserScript(source: "window.__navPlan = \(planJson);" + Self.navScript, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
        for name in (ProcessInfo.processInfo.environment["KB_PATCH"] ?? "").split(separator: ",").map(String.init) {
            guard let src = Self.patches[name] else { continue }
            ucc.addUserScript(WKUserScript(source: src, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
        }
        ucc.addUserScript(WKUserScript(source: Self.selectionScript, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
        conf.userContentController = ucc
        conf.allowsInlineMediaPlayback = true
        conf.websiteDataStore = .nonPersistent()
        web = TgWebView(frame: .zero, configuration: conf)
        web.isOpaque = false
        web.backgroundColor = .clear
        web.allowsLinkPreview = false
        web.scrollView.contentInsetAdjustmentBehavior = .never
        web.allowsBackForwardNavigationGestures = false
        web.isInspectable = true
        web.overrideUserInterfaceStyle = .dark
        web.navigationDelegate = self

        view.addSubview(background)
        view.addSubview(web)
        view.addSubview(header)
        header.addSubview(titleLabel)
        header.addSubview(bits)

        NotificationCenter.default.addObserver(forName: UIResponder.keyboardWillChangeFrameNotification, object: nil, queue: nil) { [weak self] n in
            self?.keyboardWillChange(n)
        }
        for (name, tag) in [(UIResponder.keyboardDidChangeFrameNotification, "didChange"), (UIResponder.keyboardDidShowNotification, "didShow"), (UIResponder.keyboardDidHideNotification, "didHide")] {
            NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { _ in Log.shared.add("KB", tag) }
        }
        link = CADisplayLink(target: self, selector: #selector(onTick))
        link?.add(to: .main, forMode: .common)
    }

    // Порожній екран сценарію — це падіння процесу симулятора чи наша помилка? Без цих рядків не відрізнити.
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { Log.shared.add("CRASH", "процес сторінки впав — перезавантажуємо"); jsPending = false; webView.reload() }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { Log.shared.add("NAVFAIL", error.localizedDescription) }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { Log.shared.add("NAVFAIL", error.localizedDescription) }

    private var loaded = false
    private var lastSize: CGSize = .zero
    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        background.frame = view.bounds
        header.frame = CGRect(x: 0, y: 0, width: view.bounds.width, height: topInset)
        titleLabel.frame = CGRect(x: 60, y: topInset - 50, width: view.bounds.width - 120, height: 24)
        bits.frame = CGRect(x: 20, y: topInset - 18, width: view.bounds.width - 40, height: 12)
        if !loaded, view.window != nil, view.bounds.width > 0 {
            loaded = true
            containerLayoutUpdated(duration: 0)
            let user = "{\"id\":111222333,\"first_name\":\"Test\",\"username\":\"tester\",\"language_code\":\"uk\"}"
            let q = { (s: String) -> String in s.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? s }
            let initData = "user=\(q(user))&auth_date=\(Int(Date().timeIntervalSince1970))&hash=mock"
            let theme = "{\"bg_color\":\"#000000\",\"text_color\":\"#ffffff\",\"secondary_bg_color\":\"#1c1c1d\"}"
            let url = "\(base)/#tgWebAppData=\(q(initData))&tgWebAppVersion=9.6&tgWebAppPlatform=ios&tgWebAppThemeParams=\(q(theme))"
            Log.shared.add("INFO", "екран \(f1(view.bounds.width))x\(f1(view.bounds.height)) top=\(f1(topInset)) bottom=\(f1(bottomSafe)) iOS \(UIDevice.current.systemVersion) \(UIDevice.current.name)")
            lastSize = view.bounds.size
            web.load(URLRequest(url: URL(string: url)!))
        } else if loaded, view.bounds.size != lastSize {
            // Лише поворот: зайвий виклик посеред клавіатури скасував би затримку 0.4 с, якої тримається Telegram.
            lastSize = view.bounds.size
            containerLayoutUpdated(duration: 0)
        }
    }

    // WindowContent.swift: keyboardWillChangeFrame → inputHeight + transition
    private func keyboardWillChange(_ n: Notification) {
        let end = (n.userInfo?[UIResponder.keyboardFrameEndUserInfoKey] as? NSValue)?.cgRectValue ?? .zero
        let screenHeight = UIScreen.main.bounds.height
        var h: CGFloat = 0
        if !(end.isEmpty || end.maxY < screenHeight) { h = max(0, screenHeight - end.minY) }
        if end.minY >= screenHeight - 1 { h = 0 }
        var duration = (n.userInfo?[UIResponder.keyboardAnimationDurationUserInfoKey] as? NSNumber)?.doubleValue ?? 0
        if duration > .ulpOfOne {
            if #available(iOS 26.0, *) {} else { duration = 0.5 }
        }
        let curve = (n.userInfo?[UIResponder.keyboardAnimationCurveUserInfoKey] as? NSNumber)?.uintValue ?? 7
        Log.shared.add("KB", "willChange h=\(f1(h)) dur=\(String(format: "%.4f", duration)) curve=\(curve)")
        inputHeight = h
        containerLayoutUpdated(duration: duration)
    }

    // WebAppController.swift: containerLayoutUpdated
    private func containerLayoutUpdated(duration: Double) {
        guard loaded else { return }
        let W = view.bounds.width, H = view.bounds.height, top = topInset
        let frameBottomInset: CGFloat = inputHeight > 40 ? inputHeight : 0
        let webFrame = CGRect(x: 0, y: top, width: W, height: max(1, H - top - frameBottomInset))
        let previous = previousInputHeight
        previousInputHeight = inputHeight
        if let previous, previous == 0, inputHeight > 44, duration > 0 {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                guard let self, self.inputHeight > 44 else { return }
                self.web.scrollToActiveElement(duration: duration)
                Log.shared.add("FRAME", "відкладена рамка h=\(f1(webFrame.height))")
                updateFrame(self.web, webFrame, duration: duration)
            }
        } else {
            if web.frame != webFrame { Log.shared.add("FRAME", "рамка одразу h=\(f1(webFrame.height)) dur=\(duration)") }
            updateFrame(web, webFrame, duration: duration)
        }
        web.customInsets = UIEdgeInsets(top: 0, left: 0, bottom: inputHeight > 0 ? 0 : bottomSafe, right: 0)
        web.updateMetrics(height: webFrame.height)
        web.sendEvent("content_safe_area_changed", "{top:0,bottom:0,left:0,right:0}")
    }

    // MARK: міст JS → клієнт

    func userContentController(_ c: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any], let name = body["eventName"] as? String else { return }
        let raw = body["eventData"] as? String
        let json = raw.flatMap { $0.data(using: .utf8) }.flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]
        switch name {
        case "web_app_request_viewport", "web_app_request_safe_area", "web_app_request_content_safe_area":
            containerLayoutUpdated(duration: 0)
        case "web_app_request_theme":
            web.sendEvent("theme_changed", "{theme_params:{bg_color:\"#000000\",text_color:\"#ffffff\"}}")
        case "web_app_set_background_color":
            if let hex = json?["color"] as? String, let color = UIColor(hex: hex) {
                Log.shared.add("BG", hex)
                UIView.animate(withDuration: 0.2, delay: 0, options: [.curveLinear, .allowUserInteraction]) { self.background.backgroundColor = color }
            }
        case "web_app_hide_keyboard":
            Log.shared.add("KB", "web_app_hide_keyboard → endEditing")
            view.window?.endEditing(true)
        case "web_app_invoke_custom_method":
            guard let id = json?["req_id"] as? String, let method = json?["method"] as? String else { return }
            let params = json?["params"] as? [String: Any] ?? [:]
            var result = "true"
            switch method {
            case "saveStorageValue": if let k = params["key"] as? String { storage[k] = params["value"] as? String }
            case "getStorageValues":
                var out: [String: String] = [:]
                for k in params["keys"] as? [String] ?? [] { out[k] = storage[k] ?? "" }
                result = String(data: (try? JSONSerialization.data(withJSONObject: out)) ?? Data("{}".utf8), encoding: .utf8) ?? "{}"
            case "getStorageKeys":
                result = String(data: (try? JSONSerialization.data(withJSONObject: Array(storage.keys))) ?? Data("[]".utf8), encoding: .utf8) ?? "[]"
            case "deleteStorageValues": for k in params["keys"] as? [String] ?? [] { storage[k] = nil }
            default: break
            }
            web.sendEvent("custom_method_invoked", "{req_id:\"\(id)\", result:\(result)}")
        default: break
        }
    }

    // MARK: покадрові цифри

    private func caret(_ v: UIView) -> UIView? {
        let n = NSStringFromClass(type(of: v))
        if n.contains("Cursor") || n.contains("Caret"), !v.isHidden, v.alpha > 0.01, v.bounds.height > 6, v.bounds.width < 8 { return v }
        for s in v.subviews { if let f = caret(s) { return f } }
        return nil
    }

    @objc private func onTick() {
        bits.show(epochMs())
        guard loaded else { return }
        tick += 1
        let sv = web.scrollView
        let p = web.layer.presentation()?.frame ?? web.frame
        let so = sv.layer.presentation()?.bounds.origin.y ?? sv.contentOffset.y
        var s = "frame=\(f1(web.frame.minY)):\(f1(web.frame.height)) pres=\(f1(p.minY)):\(f1(p.height)) off=\(f1(sv.contentOffset.y))/\(f1(so)) content=\(f1(sv.contentSize.height)) inset=\(f1(sv.contentInset.bottom)) adj=\(f1(sv.adjustedContentInset.bottom))"
        if let c = caret(sv) {
            let r = c.convert(c.bounds, to: web)
            s += " caret=\(f1(r.minX)),\(f1(r.minY)),\(f1(r.height))"
        }
        if s != lastNative { lastNative = s; Log.shared.add("N", s) }
        if tick % 3 == 0, !jsPending {
            jsPending = true
            web.evaluateJavaScript("window.__kbSample ? window.__kbSample() : ''") { [weak self] r, _ in
                guard let self else { return }
                self.jsPending = false
                if let str = r as? String, !str.isEmpty, str != self.lastSample { self.lastSample = str; Log.shared.add("J", str) }
            }
        }
    }

    // MARK: скрипти сторінки

    private static let proxyScript = #"""
    (function(){ var P = function(){}; P.prototype.postEvent = function(n, d){ window.webkit.messageHandlers.performAction.postMessage({eventName:n, eventData:d}); }; window.TelegramWebviewProxy = new P(); })();
    """#
    private static let seedScript = #"""
    try { localStorage.setItem('ob_v1', JSON.stringify(['owner-fab','obj-fab','realtor-qr','col-fab'])); localStorage.setItem('ps_lang','uk'); } catch (e) {}
    """#
    private static let selectionScript = #"""
    (function(){ var css='*{-webkit-touch-callout:none;} :not(input):not(textarea):not([contenteditable="true"]){-webkit-user-select:none;}'; var s=document.createElement('style'); s.appendChild(document.createTextNode(css)); (document.head||document.getElementsByTagName('head')[0]).appendChild(s); })();
    """#
    // Експерименти поверх ГОТОВОЇ збірки (KB_PATCH=lite,slack,…): перевірити гіпотезу про рушій, не
    // перезбираючи застосунок. `lite` знімає блюр і анімації — на раннері без GPU вебпроцес інакше
    // відповідає за 300 мс замість 20, і дефекти, що залежать від порядку подій, ховаються.
    private static func css(_ c: String) -> String {
        "(function(){var s=document.createElement('style');s.textContent=\(String(reflecting: c));document.head.appendChild(s);})();"
    }
    private static let patches: [String: String] = [
        "lite": css("*,*::before,*::after{backdrop-filter:none!important;-webkit-backdrop-filter:none!important;animation:none!important}"),
        "slack": css("html.kb-shrunk body{min-height:calc(100vh + 80px)!important}"),
        "bigdoc": css("body{min-height:1000px!important}"),
        "trick": #"""
        document.addEventListener('mousedown', function(e){
          var el = e.target && e.target.closest && e.target.closest('input,textarea');
          if (!el || el === document.activeElement) return;
          var old = el.style.transform; el.style.transform = 'translateY(-2000px)';
          requestAnimationFrame(function(){ el.style.transform = old; });
        }, true);
        """#,
        "nudge": #"""
        document.addEventListener('focusin', function(){
          if (!document.documentElement.classList.contains('kb-shrunk')) return;
          setTimeout(function(){ document.body.style.minHeight = 'calc(100vh + 1px)'; requestAnimationFrame(function(){ requestAnimationFrame(function(){ document.body.style.minHeight = ''; }); }); }, 350);
        }, true);
        """#,
        "reset": #"""
        (function(){ var back = function(){ if (window.scrollY !== 0 || (window.visualViewport && window.visualViewport.pageTop !== 0)) window.scrollTo(0, 0); };
          document.addEventListener('scroll', function(e){ if (e.target === document) back(); }, true);
          if (window.visualViewport) window.visualViewport.addEventListener('scroll', back); })();
        """#,
    ]
    /// Дійти до потрібного екрана без тапів: тапи XCUITest лишаються лише для полів і клавіатури.
    private static let navScript = #"""
    (function(){ var plan = window.__navPlan || []; var i = 0;
      var visible = function(e){ var r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
      var hit = function(step){
        if (step[0] === '@') return Array.prototype.filter.call(document.querySelectorAll('[aria-label]'), function(e){ return e.getAttribute('aria-label') === step.slice(1) && visible(e); })[0];
        var w = document.createTreeWalker(document.getElementById('app-root') || document.body, NodeFilter.SHOW_TEXT), n;
        while ((n = w.nextNode())) if (n.nodeValue.trim() === step && visible(n.parentElement)) return n.parentElement;
        return null;
      };
      var go = function(){ if (i >= plan.length) { window.__navDone = 1; return; } var e = hit(plan[i]); if (e) { i++; e.click(); setTimeout(go, 700); } else setTimeout(go, 150); };
      setTimeout(go, 300);
    })();
    """#
    private static let traceScript = #"""
    (function(){
      var ev = []; var t = function(){ return Math.round(performance.timeOrigin + performance.now()); };
      var push = function(n, d){ ev.push([t(), n, d == null ? '' : d]); };
      var lab = function(e){ return e && e.getAttribute ? (e.getAttribute('aria-label') || e.tagName) : ''; };
      addEventListener('focusin', function(e){ push('focusin', lab(e.target)); }, true);
      addEventListener('focusout', function(e){ push('focusout', lab(e.target)); }, true);
      addEventListener('error', function(e){ push('JSERROR', (e.message || '') + ' @' + (e.filename || '') + ':' + e.lineno); }, true);
      addEventListener('unhandledrejection', function(e){ push('JSREJECT', String(e.reason)); });
      addEventListener('resize', function(){ push('win.resize', innerHeight); }, true);
      document.addEventListener('scroll', function(e){ if (e.target === document) push('doc.scroll', scrollY); else if (e.target.id === 'app-root') push('ROOT.scroll', e.target.scrollTop); }, true);
      var vv = window.visualViewport;
      if (vv) { vv.addEventListener('resize', function(){ push('vv.resize', vv.height); }); vv.addEventListener('scroll', function(){ push('vv.scroll', vv.offsetTop + '/' + vv.pageTop); }); }
      document.addEventListener('DOMContentLoaded', function(){
        var de = document.documentElement, last = '';
        new MutationObserver(function(){
          var cur = 'kbh=' + de.style.getPropertyValue('--keyboard-h') + ' tgvh=' + de.style.getPropertyValue('--tg-vh') + ' cls=' + de.className;
          if (cur !== last) { last = cur; push('css', cur); }
        }).observe(de, { attributes: true, attributeFilter: ['style', 'class'] });
        setInterval(function(){
          var p = window.TelegramGameProxy; if (!p || p.__h || !p.receiveEvent) return; var o = p.receiveEvent; p.__h = 1;
          p.receiveEvent = function(n, d){ if (n === 'viewport_changed') push('tg.viewport', d && d.height); return o.apply(this, arguments); };
        }, 100);
      });
      window.__kbSample = function(){
        var a = document.activeElement; if (a === document.body) a = null;
        var r = a ? a.getBoundingClientRect() : null;
        var root = document.getElementById('app-root'); var rr = root ? root.getBoundingClientRect() : null;
        var b = (a && a.closest && a.closest('.body')) || document.querySelector('.body');
        var veil = document.querySelector('.kb-veil'); var cs = getComputedStyle(document.documentElement);
        return JSON.stringify({ ih: innerHeight, dsh: document.documentElement.scrollHeight, sy: scrollY,
          vv: vv ? [Math.round(vv.height * 10) / 10, vv.offsetTop, vv.pageTop] : null,
          kbh: cs.getPropertyValue('--keyboard-h').trim(), tgvh: cs.getPropertyValue('--tg-vh').trim(),
          root: rr ? [Math.round(rr.top * 10) / 10, Math.round(rr.height * 10) / 10] : null, rst: root ? root.scrollTop : null,
          act: r ? [lab(a), Math.round(r.top * 10) / 10, Math.round(r.height * 10) / 10] : null,
          body: b ? [Math.round(b.scrollTop), b.scrollHeight, b.clientHeight] : null,
          veil: veil ? Math.round(veil.getBoundingClientRect().height) : null, ev: ev.splice(0) });
      };
    })();
    """#
}

private extension UIColor {
    convenience init?(hex: String) {
        var s = hex; if s.hasPrefix("#") { s.removeFirst() }
        guard s.count == 6, let v = UInt32(s, radix: 16) else { return nil }
        self.init(red: CGFloat((v >> 16) & 255) / 255, green: CGFloat((v >> 8) & 255) / 255, blue: CGFloat(v & 255) / 255, alpha: 1)
    }
}

// MARK: - Застосунок

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, configurationForConnecting session: UISceneSession,
                     options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let c = UISceneConfiguration(name: nil, sessionRole: session.role)
        c.delegateClass = SceneDelegate.self
        return c
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let ws = scene as? UIWindowScene else { return }
        let w = UIWindow(windowScene: ws)
        w.overrideUserInterfaceStyle = .dark
        w.rootViewController = HostController()
        w.makeKeyAndVisible()
        window = w
    }
}
