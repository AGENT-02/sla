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
        '* { animation-duration: 0.01ms !important; transition-duration: 0.01ms !important; scroll-behavior: auto !important; }',
        // Fake web fullscreen (org-style): player fills viewport,
        // native AVPlayer never engages.
        'html.ytfs-on, html.ytfs-on body { overflow: hidden !important; }',
        'html.ytfs-on .ytfs-player { position: fixed !important; inset: 0 !important; width: 100vw !important; height: 100dvh !important; max-width: none !important; max-height: none !important; z-index: 2147483646 !important; background: #000 !important; margin: 0 !important; }',
        'html.ytfs-on .ytfs-player video { width: 100% !important; height: 100% !important; object-fit: contain !important; }',
        '#ytfs-close { position: fixed !important; top: calc(env(safe-area-inset-top, 0px) + 10px) !important; left: 12px !important; z-index: 2147483647 !important; width: 38px !important; height: 38px !important; border-radius: 19px !important; background: rgba(0,0,0,0.55) !important; color: #fff !important; font-size: 20px !important; line-height: 38px !important; text-align: center !important; border: none !important; }'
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
            if (!v.hasAttribute('playsinline')) v.setAttribute('playsinline', '1');
            if (!v.hasAttribute('webkit-playsinline')) v.setAttribute('webkit-playsinline', '1');
            v.playsInline = true;
          }
        } catch (e) {}
      }

      // Fullscreen: native AVPlayer paths are ALWAYS blocked.
      // Tapping YouTube's fullscreen button toggles fake web
      // fullscreen instead (player fixed to viewport, org-style).
      var ytfsOn = false;
      function ytfsNotify() {
        try { window.webkit.messageHandlers.ytfs.postMessage(ytfsOn ? 'on' : 'off'); } catch (e) {}
      }
      function ytfsPlayer() {
        var v = document.querySelector('video');
        var el = v && v.closest ? v.closest('#player, .html5-video-player, ytm-player, #movie_player') : null;
        return el || document.querySelector('#player, .html5-video-player, ytm-player, #movie_player');
      }
      var ytfsSaved = [];
      function ytfsApplyStyles(on) {
        if (!on) {
          for (var i = 0; i < ytfsSaved.length; i++) {
            try { ytfsSaved[i][0].style.cssText = ytfsSaved[i][1]; } catch (e) {}
          }
          ytfsSaved = [];
          return;
        }
        var v = document.querySelector('video');
        if (!v) return;
        var container = ytfsPlayer();
        var chain = [];
        var node = v;
        while (node && node !== document.body) {
          chain.push(node);
          if (container && node === container) break;
          node = node.parentElement;
        }
        ytfsSaved = chain.map(function (el) { return [el, el.style.cssText]; });
        chain.forEach(function (el) {
          try {
            var st = el.style;
            st.setProperty('position', 'fixed', 'important');
            st.setProperty('inset', '0', 'important');
            st.setProperty('top', '0', 'important');
            st.setProperty('left', '0', 'important');
            st.setProperty('width', '100vw', 'important');
            st.setProperty('height', '100dvh', 'important');
            st.setProperty('max-width', 'none', 'important');
            st.setProperty('max-height', 'none', 'important');
            st.setProperty('margin', '0', 'important');
            st.setProperty('padding', '0', 'important');
            st.setProperty('transform', 'none', 'important');
            st.setProperty('background', '#000', 'important');
            st.setProperty('object-fit', 'contain', 'important');
          } catch (e) {}
        });
        try { v.style.setProperty('z-index', '0', 'important'); } catch (e) {}
        if (container) {
          try { container.style.setProperty('z-index', '2147483646', 'important'); } catch (e) {}
        }
      }
      function ytfsSet(on) {
        ytfsOn = on;
        var el = ytfsPlayer();
        document.documentElement.classList.toggle('ytfs-on', on);
        if (el) el.classList.toggle('ytfs-player', on);
        ytfsApplyStyles(on);
        var close = document.getElementById('ytfs-close');
        if (on && !close) {
          close = document.createElement('button');
          close.id = 'ytfs-close';
          close.textContent = '\u2715';
          close.addEventListener('click', function (e) {
            e.preventDefault(); e.stopPropagation(); ytfsSet(false);
          }, true);
          document.body.appendChild(close);
        } else if (!on && close) {
          close.remove();
        }
        try {
          if (on && screen.orientation && screen.orientation.lock) {
            var pr = screen.orientation.lock('landscape');
            if (pr && pr.catch) pr.catch(function () {});
          } else if (!on && screen.orientation && screen.orientation.unlock) {
            screen.orientation.unlock();
          }
        } catch (e) {}
        ytfsNotify();
        window.dispatchEvent(new Event('resize'));
        try {
          var v = document.querySelector('video');
          if (v) { var pr2 = v.play(); if (pr2 && pr2.catch) pr2.catch(function () {}); }
        } catch (e) {}
        setTimeout(function () { window.dispatchEvent(new Event('resize')); }, 50);
      }
      document.addEventListener('click', function (e) {
        try {
          var t = e.target;
          var btn = t && t.closest
            ? t.closest('.fullscreen-icon, button[aria-label*="fullscreen" i], [aria-label*="full screen" i]')
            : null;
          if (btn) {
            e.preventDefault();
            e.stopPropagation();
            ytfsSet(!ytfsOn);
          }
        } catch (err) {}
      }, true);
      // Capture-phase play listener: stamp playsinline on the
      // target before playback progresses, even for videos the
      // observer/interval hasn't seen yet.
      document.addEventListener('play', function (e) {
        try {
          var v = e.target;
          if (v && v.tagName === 'VIDEO') {
            v.setAttribute('playsinline', '1');
            v.setAttribute('webkit-playsinline', '1');
            v.playsInline = true;
          }
        } catch (err) {}
      }, true);
      try {
        var origEnterFS = HTMLVideoElement.prototype.webkitEnterFullscreen;
        if (origEnterFS) {
          HTMLVideoElement.prototype.webkitEnterFullscreen = function () {
            return;
            return origEnterFS.apply(this, arguments);
          };
        }
      } catch (e) {}
      // webkitSetPresentationMode('fullscreen') is the other
      // door into native AVPlayer (likely how v4 was bypassed).
      // Block only 'fullscreen'; 'inline'/'picture-in-picture'
      // pass through, as does fullscreen after a real button tap.
      try {
        var origSetMode = HTMLVideoElement.prototype.webkitSetPresentationMode;
        if (origSetMode) {
          HTMLVideoElement.prototype.webkitSetPresentationMode = function (mode) {
            if (mode === 'fullscreen') return;
            return origSetMode.apply(this, arguments);
          };
        }
        var origEnterFSCap = HTMLVideoElement.prototype.webkitEnterFullScreen;
        if (origEnterFSCap) {
          HTMLVideoElement.prototype.webkitEnterFullScreen = function () {
            return;
            return origEnterFSCap.apply(this, arguments);
          };
        }
      } catch (e) {}
      try {
        var origReqFS = Element.prototype.requestFullscreen;
        if (origReqFS) {
          Element.prototype.requestFullscreen = function () {
            return Promise.resolve();
            return origReqFS.apply(this, arguments);
          };
        }
        var origWebkitReqFS = Element.prototype.webkitRequestFullscreen;
        if (origWebkitReqFS) {
          Element.prototype.webkitRequestFullscreen = function () {
            return;
            return origWebkitReqFS.apply(this, arguments);
          };
        }
      } catch (e) {}
      // playsinline must be set before play(), not after.
      try {
        var origPlay = HTMLMediaElement.prototype.play;
        HTMLMediaElement.prototype.play = function () {
          try {
            this.setAttribute('playsinline', '1');
            this.setAttribute('webkit-playsinline', '1');
            this.playsInline = true;
          } catch (err) {}
          return origPlay.apply(this, arguments);
        };
      } catch (e) {}

      document.addEventListener('play', function (e) {
        try {
          var v = e.target;
          if (v && v.setAttribute) {
            v.setAttribute('playsinline', '1');
            v.setAttribute('webkit-playsinline', '1');
            v.playsInline = true;
          }
        } catch (err) {}
      }, true);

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
