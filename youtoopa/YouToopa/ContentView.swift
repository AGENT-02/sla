import SwiftUI

private let bg = Color(red: 15/255, green: 15/255, blue: 15/255)
private let ytRed = Color(red: 1, green: 0, blue: 0)

struct ContentView: View {
    @StateObject private var model = WebModel()
    @State private var showSearch = false
    @State private var query = ""
    @FocusState private var searchFocused: Bool
    /// Bubble center x while dragging the tab pill; nil when settled.
    @State private var dragCenterX: CGFloat? = nil

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                if !model.isWatchPage {
                    if showSearch { searchBar } else { topBar }
                    progressBar
                }
                YouTubeWebView(webView: model.webView)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(bg)
            }
            if let dbg = model.debugText {
                Text(dbg)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.green)
                    .padding(6)
                    .background(Color.black.opacity(0.75))
                    .cornerRadius(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, 8)
                    .padding(.bottom, model.isWatchPage ? 24 : 110)
            }
            if !model.isWatchPage {
                tabPill
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .background(bg.ignoresSafeArea())
        .animation(.easeInOut(duration: 0.25), value: model.isWatchPage)
    }

    // MARK: - Top bar (YouTube iOS style)

    private var topBar: some View {
        HStack(spacing: 18) {
            HStack(spacing: 5) {
                ZStack {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(ytRed)
                        .frame(width: 30, height: 21)
                    Image(systemName: "play.fill")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundColor(.white)
                }
                Text("YouToopa")
                    .font(.system(size: 19, weight: .bold))
                    .foregroundColor(.white)
                    .tracking(-0.5)
            }
            Spacer()
            Button { model.load(path: "/feed/notifications") } label: {
                Image(systemName: "bell")
                    .font(.system(size: 20))
                    .foregroundColor(.white)
            }
            Button {
                showSearch = true
                searchFocused = true
            } label: {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 20, weight: .medium))
                    .foregroundColor(.white)
            }
        }
        .padding(.horizontal, 16)
        .frame(height: 52)
        .background(bg)
    }

    private var searchBar: some View {
        HStack(spacing: 10) {
            Button {
                showSearch = false
                query = ""
            } label: {
                Image(systemName: "arrow.left")
                    .font(.system(size: 18, weight: .medium))
                    .foregroundColor(.white)
            }
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .foregroundColor(Color(white: 0.6))
                TextField("Search YouTube", text: $query)
                    .foregroundColor(.white)
                    .tint(ytRed)
                    .autocorrectionDisabled()
                    .submitLabel(.search)
                    .focused($searchFocused)
                    .onSubmit {
                        model.search(query)
                        showSearch = false
                    }
                if !query.isEmpty {
                    Button { query = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundColor(Color(white: 0.6))
                    }
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 38)
            .background(Color(white: 0.16))
            .clipShape(Capsule())
        }
        .padding(.horizontal, 12)
        .frame(height: 52)
        .background(bg)
    }

    private var progressBar: some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                Color.clear
                if model.isLoading {
                    ytRed.frame(width: geo.size.width * model.progress, height: 2)
                        .animation(.linear(duration: 0.15), value: model.progress)
                }
            }
        }
        .frame(height: 2)
    }

    // MARK: - Floating tab pill (org YouTube style)

    private var tabPill: some View {
        GeometryReader { geo in
            let innerW = geo.size.width - 16
            let tabW = innerW / CGFloat(YouTab.allCases.count)
            let selectedIdx = YouTab.allCases.firstIndex(of: model.selectedTab) ?? 0
            let settledCenter = tabW * (CGFloat(selectedIdx) + 0.5)
            let center = min(max(dragCenterX ?? settledCenter, tabW / 2), innerW - tabW / 2)
            let nearestIdx = min(max(Int(center / tabW), 0), YouTab.allCases.count - 1)

            ZStack(alignment: .leading) {
                // Selection bubble follows the finger, springs to tab on release
                Capsule()
                    .fill(Color.white.opacity(0.16))
                    .frame(width: tabW - 10, height: 44)
                    .offset(x: center - (tabW - 10) / 2)
                HStack(spacing: 0) {
                    ForEach(Array(YouTab.allCases.enumerated()), id: \.element) { idx, tab in
                        Image(systemName: tab.symbol(selected: nearestIdx == idx))
                            .font(.system(size: 22, weight: .medium))
                            .foregroundColor(nearestIdx == idx ? .white : Color(white: 0.55))
                            .frame(width: tabW, height: 56)
                            .contentShape(Rectangle())
                    }
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 56)
            .modifier(LiquidGlassPill())
            .contentShape(Capsule())
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { value in
                        // value.location is in pill coordinates incl. 8pt padding
                        dragCenterX = value.location.x - 8
                    }
                    .onEnded { value in
                        let x = min(max(value.location.x - 8, tabW / 2), innerW - tabW / 2)
                        let idx = min(max(Int(x / tabW), 0), YouTab.allCases.count - 1)
                        withAnimation(.spring(response: 0.32, dampingFraction: 0.78)) {
                            dragCenterX = nil
                        }
                        let tab = YouTab.allCases[idx]
                        if tab != model.selectedTab { model.open(tab: tab) }
                    }
            )
            .animation(dragCenterX == nil ? .spring(response: 0.32, dampingFraction: 0.78) : nil,
                       value: center)
        }
        .frame(height: 56)
        .padding(.horizontal, 28)
        .padding(.bottom, 10)
    }
}

/// Liquid Glass on iOS 26+, material fallback below.
/// Compiler guard: glassEffect needs the iOS 26 SDK (Xcode 26+);
/// older CI SDKs compile the fallback only.
private struct LiquidGlassPill: ViewModifier {
    func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            content
                .glassEffect(.regular.interactive(), in: Capsule())
                .shadow(color: .black.opacity(0.35), radius: 14, y: 6)
        } else {
            fallback(content)
        }
        #else
        fallback(content)
        #endif
    }

    private func fallback(_ content: Content) -> some View {
        content.background(
            Capsule()
                .fill(.ultraThinMaterial)
                .overlay(Capsule().fill(Color(white: 0.12).opacity(0.55)))
                .overlay(Capsule().stroke(Color.white.opacity(0.08), lineWidth: 1))
                .shadow(color: .black.opacity(0.45), radius: 14, y: 6)
        )
    }
}
