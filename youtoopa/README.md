# YouToopa

YouTube Web inside a native iOS shell that mimics the original YouTube
app design: dark theme (#0F0F0F), native top bar (logo, notifications,
search, avatar), native bottom tab bar (Home / Shorts / + /
Subscriptions / You), red accent (#FF0000). The web page's own header
and bottom nav are hidden by injected CSS so the native chrome
replaces them.

- Bundle ID: `com.ali.YouToopa` · Display name: YouToopa · iOS 17+
- Loads **m.youtube.com** (mobile site), not desktop www. The mobile
  site is far lighter and phone-shaped; desktop YouTube in a phone
  webview is the main reason other YouTube IPAs lag.
- Persistent website data store, so Google login survives relaunch.
  Login happens entirely on Google's own pages — no native credential
  form, no password handling, no token extraction.
- No ad-blocking, no download extraction, no private APIs. Ads remain,
  exactly like YouTube Web in a browser.
- Native search field → `/results?search_query=…`
- Tabs navigate web routes: `/`, `/shorts`, `/feed/subscriptions`,
  `/feed/you`, center + opens `/upload`.
- Injected JS (`YouToopa/Injection.swift`): hides web chrome and
  install-app prompts, forces dark background, kills decorative
  animations, caps default quality at 720p (best-effort), re-applies
  on SPA navigation via MutationObserver + history hooks.

## Build

### GitHub Actions (no Mac needed)
Push this folder to a repo, run the **Build unsigned IPA** workflow
(`.github/workflows/build-ipa.yml`, macos-14 runner), download the
`YouToopa-unsigned-ipa` artifact.

### Local Mac
```bash
bash build.sh   # requires Xcode; produces unsigned YouToopa.ipa
```

## Sign & install
The IPA is unsigned. Sign it with your usual tool (AltStore,
SideStore, Feather, or your certificate) and install. Bundle ID is
`com.ali.YouToopa`; change it in the target build settings if your
signing setup needs a different one.

## Honest limitations
- **Google login may refuse some accounts** with "This browser or app
  may not be secure" — Google sometimes blocks sign-in from embedded
  webviews. Workarounds: try again (it is inconsistent), use an
  account without advanced protection, or sign in once via
  `accounts.google.com` in the app. There is no clean cookie transfer
  from Safari; if Google hard-blocks your account, this shell cannot
  fix that.
- **Background play**: not guaranteed. iOS suspends webview media when
  the app backgrounds; PiP is enabled in the webview config and works
  when the player offers it, but YouTube may gate it behind Premium
  on web.
- **Ads remain.** No ad-blocking by design.
- **Upload (+ tab)** opens YouTube's web upload page; camera/photo
  permissions are declared, but web upload UX is clunkier than native.
- **DOM fragility**: hiding web chrome depends on YouTube's current
  mobile DOM selectors. If YouTube renames elements, the web header
  may reappear until `Injection.swift` selectors are updated. The app
  still works either way.
- Video smoothness depends on the web player; 720p cap helps, but this
  will never be as light as the native app's AVPlayer pipeline.
