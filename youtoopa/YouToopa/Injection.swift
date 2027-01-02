import Foundation

/// CSS/JS injected at document start on every page.
/// Goals: native chrome replaces the web header/bottom nav,
/// dark theme, no install-app prompts, less animation work.
/// Everything is defensive: YouTube's DOM changes often, so
/// selectors are best-effort and re-applied on SPA navigation.
enum Injection {
    static let js = #"""
    (function () {
      'use strict';
      if (window.__youtoopaInjected) return;
      window.__youtoopaInjected = true;

      var CSS = [
        ':root { color-scheme: dark !important; }',
        'html, body { background: #0f0f0f !important; }',
        // Web chrome replaced by native top bar / tab bar
        'ytm-mobile-topbar-renderer,',
        'ytm-pivot-bar-renderer,',
        'header.mobile-topbar-header,',
        '.mobile-topbar-header,',
        'ytm-header-bar,',
        '#header-bar { display: none !important; }',
        // Install-app / open-in-app prompts
        'ytm-mealbar-promo-renderer,',
        'ytm-app-promo-renderer,',
        '.ytm-app-promo,',
        'ytm-upsell-dialog-renderer { display: none !important; }',
        // Content was padded for the hidden bars
        'ytm-app { padding-top: 0 !important; padding-bottom: 96px !important; }',
        '#app { margin-top: 0 !important; }',
        // Cheaper rendering: kill decorative animation work
        '* { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; scroll-behavior: auto !important; }'
      ].join('\n');

      function applyStyle() {
        try {
          var el = document.getElementById('youtoopa-style');
          if (!el) {
            el = document.createElement('style');
            el.id = 'youtoopa-style';
            (document.head || document.documentElement).appendChild(el);
          }
          if (el.textContent !== CSS) el.textContent = CSS;
          document.documentElement.setAttribute('dark', '');
        } catch (e) {}
      }

      // Inline playback like the org app: without playsinline,
      // iOS forces the native AVPlayer fullscreen on tap even
      // when allowsInlineMediaPlayback is true.
      function fixVideos() {
        try {
          var vids = document.querySelectorAll('video');
          for (var i = 0; i < vids.length; i++) {
            var v = vids[i];
            if (!v.hasAttribute('playsinline')) v.setAttribute('playsinline', '');
            if (!v.hasAttribute('webkit-playsinline')) v.setAttribute('webkit-playsinline', '');
            v.playsInline = true;
          }
        } catch (e) {}
      }

      applyStyle();
      fixVideos();
      document.addEventListener('DOMContentLoaded', function () { applyStyle(); fixVideos(); });
      setInterval(fixVideos, 500);

      // YouTube is an SPA: re-apply after client-side navigation
      // and whenever the DOM mutates enough to drop our style.
      var pending = false;
      function schedule() {
        if (pending) return;
        pending = true;
        requestAnimationFrame(function () { pending = false; applyStyle(); fixVideos(); });
      }
      try {
        new MutationObserver(schedule).observe(document.documentElement, {
          childList: true, subtree: true
        });
      } catch (e) {}
      ['pushState', 'replaceState'].forEach(function (name) {
        var orig = history[name];
        history[name] = function () {
          var r = orig.apply(this, arguments);
          schedule();
          return r;
        };
      });
      window.addEventListener('popstate', schedule);

      // Reasonable default quality cap for smoothness on mobile data.
      // Best-effort only; the player may ignore it.
      setInterval(function () {
        try {
          var p = document.getElementById('movie_player');
          if (p && p.setPlaybackQualityRange) {
            p.setPlaybackQualityRange('hd720', 'hd720');
          }
        } catch (e) {}
      }, 4000);
    })();
    """#
}
