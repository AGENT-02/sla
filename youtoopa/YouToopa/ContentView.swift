import SwiftUI

private let bg = Color(red: 15/255, green: 15/255, blue: 15/255)
private let ytRed = Color(red: 1, green: 0, blue: 0)

struct ContentView: View {
    @StateObject private var model = WebModel()
    @State private var showSearch = false
    @State private var query = ""
    @FocusState private var searchFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            if showSearch { searchBar } else { topBar }
            progressBar
            YouTubeWebView(webView: model.webView)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(bg)
            tabBar
        }
        .background(bg.ignoresSafeArea())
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
            Button { model.open(tab: .you) } label: {
                Image(systemName: "person.crop.circle.fill")
                    .font(.system(size: 26))
                    .foregroundColor(Color(white: 0.75))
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

    // MARK: - Bottom tab bar

    private var tabBar: some View {
        VStack(spacing: 0) {
            Divider().background(Color(white: 0.2))
            HStack(alignment: .top, spacing: 0) {
                ForEach(YouTab.allCases, id: \.self) { tab in
                    Button { model.open(tab: tab) } label: {
                        VStack(spacing: 3) {
                            Image(systemName: tab.symbol)
                                .font(.system(size: tab == .create ? 30 : 21,
                                              weight: tab == .create ? .light : .regular))
                            if !tab.title.isEmpty {
                                Text(tab.title)
                                    .font(.system(size: 10))
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.7)
                                    .allowsTightening(true)
                            }
                        }
                        .foregroundColor(model.selectedTab == tab ? .white : Color(white: 0.85))
                        .frame(maxWidth: .infinity)
                        .padding(.top, 7)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.bottom, 4)
        }
        .background(bg)
    }
}
