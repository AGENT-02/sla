import SwiftUI
import WebKit
import Combine

enum YouTab: String, CaseIterable {
    case home, shorts, subscriptions, you

    var title: String {
        switch self {
        case .home: return "Home"
        case .shorts: return "Shorts"
        case .subscriptions: return "Subscriptions"
        case .you: return "You"
        }
    }

    func symbol(selected: Bool) -> String {
        switch self {
        case .home: return selected ? "house.fill" : "house"
        case .shorts: return selected ? "play.rectangle.fill" : "play.rectangle"
        case .subscriptions: return selected ? "rectangle.stack.fill" : "rectangle.stack"
        case .you: return selected ? "person.crop.circle.fill" : "person.crop.circle"
        }
    }

    var path: String {
        switch self {
        case .home: return "/"
        case .shorts: return "/shorts"
        case .subscriptions: return "/feed/subscriptions"
        case .you: return "/feed/you"
        }
    }
}

final class WebModel: NSObject, ObservableObject, WKNavigationDelegate, WKScriptMessageHandler {
    // m.youtube.com: the mobile site is far lighter than desktop www,
    // its layout is designed for phone widths, and it supports
    // Home / Shorts / Subscriptions / You routes. Desktop www in a
    // phone webview is the main reason other YouTube IPAs lag.
    static let base = "https://m.youtube.com"

    let webView: WKWebView
    @Published var selectedTab: YouTab = .home
    @Published var progress: Double = 0
    @Published var isLoading = false
    @Published var isWatchPage = false
    @Published var debugText: String? = nil
    private var debugHide: DispatchWorkItem? = nil
    private var cancellables = Set<AnyCancellable>()

    override init() {
        let config = WKWebViewConfiguration()
        // Persistent store: Google login cookies survive relaunch.
        config.websiteDataStore = .default()
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        config.allowsPictureInPictureMediaPlayback = true

        let script = WKUserScript(
            source: Injection.js,
            injectionTime: .atDocumentStart,
            // Player may live in an iframe; inject everywhere.
            forMainFrameOnly: false
        )
        config.userContentController.addUserScript(script)
        // ytdebug handler added after init via weak proxy below

        webView = WKWebView(frame: .zero, configuration: config)
        super.init()

        webView.navigationDelegate = self
        webView.configuration.userContentController.add(WeakScriptHandler(self), name: "ytdebug")
        webView.allowsBackForwardNavigationGestures = true
        webView.scrollView.backgroundColor = UIColor(red: 15/255, green: 15/255, blue: 15/255, alpha: 1)
        webView.backgroundColor = webView.scrollView.backgroundColor
        webView.isOpaque = false
        // No customUserAgent: default WKWebView UA (v6 test — Safari UA
        // may make YouTube serve a player that forces native fullscreen).

        let refresh = UIRefreshControl()
        refresh.tintColor = .white
        refresh.addTarget(self, action: #selector(reload), for: .valueChanged)
        webView.scrollView.refreshControl = refresh

        webView.publisher(for: \.estimatedProgress)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] in self?.progress = $0 }
            .store(in: &cancellables)
        webView.publisher(for: \.isLoading)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] in
                self?.isLoading = $0
                if !$0 { self?.webView.scrollView.refreshControl?.endRefreshing() }
            }
            .store(in: &cancellables)
        webView.publisher(for: \.url)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] url in self?.syncTab(with: url) }
            .store(in: &cancellables)

        load(path: YouTab.home.path)
    }

    @objc private func reload() { webView.reload() }

    func load(path: String) {
        guard let url = URL(string: Self.base + path) else { return }
        webView.load(URLRequest(url: url))
    }

    func open(tab: YouTab) {
        selectedTab = tab
        load(path: tab.path)
    }

    func search(_ query: String) {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let encoded = trimmed.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed)
        else { return }
        load(path: "/results?search_query=\(encoded)")
    }

    func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
        guard m.name == "ytdebug" else { return }
        let text = String(describing: m.body)
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.debugText = text
            self.debugHide?.cancel()
            let work = DispatchWorkItem { [weak self] in self?.debugText = nil }
            self.debugHide = work
            DispatchQueue.main.asyncAfter(deadline: .now() + 5, execute: work)
        }
    }

    private func syncTab(with url: URL?) {
        guard let path = url?.path else { return }
        isWatchPage = path.hasPrefix("/watch")
        if path.hasPrefix("/shorts") { selectedTab = .shorts }
        else if path.hasPrefix("/feed/subscriptions") { selectedTab = .subscriptions }
        else if path.hasPrefix("/feed/you") || path.hasPrefix("/feed/library") { selectedTab = .you }
        else if path == "/" { selectedTab = .home }
    }

    // Keep YouTube + Google sign-in inside the webview; send
    // everything else (external links in descriptions) to Safari.
    func webView(_ webView: WKWebView,
                 decidePolicyFor navigationAction: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = navigationAction.request.url,
              let host = url.host?.lowercased() else {
            decisionHandler(.allow)
            return
        }
        let internalHosts = ["youtube.com", "youtu.be", "google.com",
                             "googleusercontent.com", "gstatic.com", "ytimg.com"]
        // Force inline playback at the URL level: without
        // playsinline=1 YouTube's player goes native fullscreen
        // on iOS despite allowsInlineMediaPlayback. Redirect
        // watch/shorts loads that lack the param (loop-safe:
        // the redirected URL carries it, so it passes through).
        let isYouTube = host == "youtube.com" || host.hasSuffix(".youtube.com")
        let needsInline = url.path.hasPrefix("/watch") || url.path.hasPrefix("/shorts/")
        let hasInline = URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?.contains(where: { $0.name == "playsinline" }) ?? false
        if isYouTube, needsInline, !hasInline,
           navigationAction.targetFrame?.isMainFrame ?? true,
           var components = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            components.queryItems = (components.queryItems ?? [])
                + [URLQueryItem(name: "playsinline", value: "1")]
            if let redirected = components.url {
                decisionHandler(.cancel)
                webView.load(URLRequest(url: redirected))
                return
            }
        }
        if internalHosts.contains(where: { host == $0 || host.hasSuffix("." + $0) }) {
            decisionHandler(.allow)
        } else if navigationAction.navigationType == .linkActivated {
            UIApplication.shared.open(url)
            decisionHandler(.cancel)
        } else {
            decisionHandler(.allow)
        }
    }
}

struct YouTubeWebView: UIViewRepresentable {
    let webView: WKWebView
    func makeUIView(context: Context) -> WKWebView { webView }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
}


final class WeakScriptHandler: NSObject, WKScriptMessageHandler {
    weak var target: WKScriptMessageHandler?
    init(_ t: WKScriptMessageHandler) { target = t }
    func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
        target?.userContentController(c, didReceive: m)
    }
}
