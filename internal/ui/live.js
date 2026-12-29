// agent-gate live updates. Served as a static same-origin file (CSP
// script-src 'self'); loaded only on the pages with live regions (the body
// carries data-live). No inline script, no eval, no HTML built here: the
// stream (/admin/live, Server-Sent Events) carries only small notifications
// ("your requests changed", ids); the regions are fetched again as HTML
// fragments from our own origin (?fragment=<region> of the page itself –
// the same templates and authorization as the full page), parsed with
// DOMParser and their nodes adopted. Without JavaScript nothing of this runs
// and the pages behave as before.
//
// Safety of the approval surface (the pending list):
//  1. an existing card is never moved, reordered or replaced;
//  2. a new pending card is appended AFTER the cards already shown (arrival
//     order), marked "New"; its buttons – and every control after it, which
//     the insertion may have moved – ignore clicks for GUARD_MS;
//  3. a card that stops being pending is updated in place: buttons
//     disabled, the new state badge, a "no longer pending" line; it stays
//     until the page is reloaded or "Tidy" is clicked;
//  4. nothing that contains the focused element is patched (retried after
//     it loses focus); open <details> survive a replacement; the OTP field
//     is never cleared;
//  5. when content is inserted above the viewport the scroll position is
//     compensated, so nothing on screen moves.
// The server stays the authority: a stale approval is refused there.
(function () {
  "use strict";

  // The notification kinds, as in internal/ui/live.go (liveKinds; tested).
  var KINDS = ["requests", "events", "access", "all-requests", "all-events"];
  // Same-origin, relative paths only (tested against the Go routes).
  var LIVE_PATH = "/admin/live";
  var RW_PATH = "/admin/rw/";
  var GUARD_MS = 600;
  var NEW_CUE_MS = 8000;
  var WAIT_MS = 5000;
  var ID_RE = /^[0-9a-f]{24}$/;

  var body = document.body;
  var page = body ? body.getAttribute("data-live") : null;
  if (!page || !window.EventSource || !window.DOMParser || !window.fetch) { return; }

  // Which kinds make which region of the page fetch again.
  var REGIONS = {
    dashboard: { access: ["access"], pending: ["requests", "all-requests"], history: ["requests", "all-requests"], forward: ["all-events"], events: ["events", "all-events"] },
    history: { history: ["requests", "all-requests"], events: ["events", "all-events"] },
    request: { card: ["requests", "all-requests"] }
  }[page];
  if (!REGIONS) { return; }
  Object.keys(REGIONS).forEach(function (name) {
    REGIONS[name] = REGIONS[name].filter(function (k) { return KINDS.indexOf(k) >= 0; });
  });

  // ── connection indicator ──────────────────────────────────────────────
  var ind = document.querySelector("[data-live-ind]");
  var indText = ind ? ind.querySelector("[data-live-text]") : null;
  function indicate(state, text) {
    if (!ind || !indText) { return; }
    ind.setAttribute("data-state", state);
    indText.textContent = text;
  }

  // ── helpers ───────────────────────────────────────────────────────────
  function regionOf(root, name) { return root.querySelector("[data-region=\"" + name + "\"]"); }
  function kids(parent, sel) {
    return Array.prototype.filter.call(parent.children, function (e) { return e.matches(sel); });
  }
  function busy(el) {
    var a = document.activeElement;
    return !!(a && a !== body && a !== document.documentElement && el.contains(a));
  }
  function adopt(node) { return document.adoptNode(node); }

  // replace old by the adopted new node, keeping open <details> open
  function replaceKeepingOpen(old, nw) {
    var n = adopt(nw);
    var od = old.querySelectorAll("details"), nd = n.querySelectorAll("details");
    if (od.length === nd.length) {
      for (var i = 0; i < od.length; i++) { nd[i].open = od[i].open; }
    }
    old.replaceWith(n);
    return n;
  }

  // run change(); if it happens above the viewport, keep what is on screen
  // where it was (el: the element whose end marks the change)
  function stable(el, change) {
    var before = el.getBoundingClientRect().bottom;
    var after = change() || el;
    if (before < 0 && after.isConnected) {
      window.scrollBy(0, after.getBoundingClientRect().bottom - before);
    }
    return after;
  }

  // ── the click guard ───────────────────────────────────────────────────
  // For GUARD_MS after an insertion or a replacement, clicks on controls in
  // the changed part or after it in the document are ignored.
  var guard = { until: 0, from: null };
  // Several regions can change at once (a new request also brings a new
  // event further down): while a guard runs, it keeps guarding from the
  // earliest changed node, so a later change below never unguards a card
  // that has just arrived above it.
  function guardFrom(node) {
    if (!node) { return; }
    var now = Date.now(), g = guard.from;
    if (!(now < guard.until && g && g.isConnected && (g === node || (g.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING)))) {
      guard.from = node;
    }
    guard.until = now + GUARD_MS;
  }
  document.addEventListener("click", function (ev) {
    if (Date.now() >= guard.until || !guard.from || !guard.from.isConnected) { return; }
    var c = ev.target && ev.target.closest ? ev.target.closest("button, a, summary, input, select, textarea, label") : null;
    // the chip is fixed on the screen: an insertion never moves it
    if (!c || c.classList.contains("live-chip")) { return; }
    var g = guard.from;
    if (g === c || g.contains(c) || (g.compareDocumentPosition(c) & Node.DOCUMENT_POSITION_FOLLOWING)) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
    }
  }, true);

  // ── fetching fragments ────────────────────────────────────────────────
  var signedOutShown = false;
  function signedOut() {
    signedOutShown = true;
    if (es) { es.close(); }
    indicate("out", "signed out – reload");
  }

  // GET a fragment of our own origin: {status, doc}; null when signed out
  function getFragment(url) {
    return fetch(url, { credentials: "same-origin", cache: "no-store", redirect: "error", headers: { "Accept": "text/html" } })
      .then(function (r) {
        if (r.status === 401) { signedOut(); return null; }
        var type = r.headers.get("Content-Type") || "";
        if (!r.ok || type.indexOf("text/html") !== 0) { return { status: r.status, doc: null }; }
        return r.text().then(function (t) {
          return { status: r.status, doc: new DOMParser().parseFromString(t, "text/html") };
        });
      });
  }

  // the region as the page shows it: ?events=N (how many events are listed)
  // is carried over, digits only, History's search ?q= (encoded) and ?raw=1
  var EVENTS_RE = /^[0-9]{1,4}$/;
  function fragURL(name) {
    var q = "?fragment=" + encodeURIComponent(name);
    var params = new URLSearchParams(location.search);
    var n = params.get("events");
    if (n && EVENTS_RE.test(n)) { q += "&events=" + n; }
    var s = params.get("q");
    if (s) { q += "&q=" + encodeURIComponent(s); }
    if (params.get("raw") === "1") { q += "&raw=1"; }
    return location.pathname + q;
  }

  var inflight = {}, again = {}, deferred = {};
  function schedule(name) {
    if (inflight[name]) { again[name] = true; return; }
    inflight[name] = true;
    setTimeout(function () {
      getFragment(fragURL(name)).then(function (res) {
        if (res && res.doc) { apply(name, res.doc); }
      }).catch(function () { /* the next notification tries again */ }).then(function () {
        inflight[name] = false;
        if (again[name]) { again[name] = false; schedule(name); }
      });
    }, 100);
  }

  // rule 4: a region skipped because the person is working in el is
  // fetched again once el no longer holds the focus (on focusout, and – as
  // focus events do not fire while the window is in the background – by a
  // cheap local check every second, without any request)
  var retryTimer = null;
  function later(name, el) {
    deferred[name] = el || true;
    if (!retryTimer) { retryTimer = setTimeout(retryDeferred, 1000); }
  }
  function retryDeferred() {
    if (retryTimer) { clearTimeout(retryTimer); }
    retryTimer = null;
    var left = false;
    Object.keys(deferred).forEach(function (n) {
      var el = deferred[n];
      if (!el) { return; }
      if (el !== true && el.isConnected && busy(el)) { left = true; return; }
      deferred[n] = false;
      schedule(n);
    });
    if (left) { retryTimer = setTimeout(retryDeferred, 1000); }
  }
  document.addEventListener("focusout", function () { setTimeout(retryDeferred, 50); });

  function apply(name, doc) {
    var cur = regionOf(document, name), next = regionOf(doc, name);
    if (!cur || !next) { return; }
    if (name === "pending") { applyPending(cur, next); }
    else if (name === "history") { applyRows(name, cur, next, "ul.hist", "li.hist-row", "data-rid", false); }
    else if (name === "events") { applyRows(name, cur, next, "tbody", "tr[data-key]", "data-key", true); }
    else if (name === "access") { applyAccess(cur, next); }
    else if (name === "forward") { replaceRegion(name, cur, next); }
    else if (name === "card") { applyCard(cur, next); }
  }

  // a region without approval controls (forward state, an empty list that
  // gets its first entries): replaced as a whole
  function replaceRegion(name, cur, next) {
    if (busy(cur)) { later(name, cur); return; }
    if (cur.textContent === next.textContent) { return; }
    var n = stable(cur, function () { return replaceKeepingOpen(cur, next); });
    guardFrom(n);
  }

  // ── the pending list ──────────────────────────────────────────────────
  var baseTitle = document.title;
  function updateTitle() {
    var r = regionOf(document, "pending");
    if (!r) { return; }
    var n = parseInt(r.getAttribute("data-count"), 10) || 0;
    document.title = n > 0 ? "(" + n + ") " + baseTitle : baseTitle;
  }

  function applyPending(cur, next) {
    var have = {}, want = {}, fresh = [];
    kids(cur, "article[data-rid]").forEach(function (c) { have[c.getAttribute("data-rid")] = c; });
    kids(next, "article[data-rid]").forEach(function (c) {
      var id = c.getAttribute("data-rid");
      want[id] = true;
      if (!have[id]) { fresh.push(c); }
    });
    // rule 3: no longer pending → in place (unless the person is in it)
    Object.keys(have).forEach(function (id) {
      var c = have[id];
      if (want[id] || c.hasAttribute("data-live-gone")) { return; }
      if (busy(c)) { later("pending", c); return; }
      retire(c, null);
    });
    var head = kids(cur, ".section-head")[0], nhead = kids(next, ".section-head")[0];
    // rule 2: new cards appended after the existing ones
    if (fresh.length) {
      stable(cur, function () {
        kids(cur, "p.empty").forEach(function (p) { p.remove(); });
        if (!head && nhead) {
          head = adopt(nhead);
          nhead = null;
          cur.insertBefore(head, cur.firstChild);
        }
        var first = null;
        fresh.forEach(function (c) {
          var n = adopt(c);
          markNew(n);
          cur.appendChild(n);
          if (!first) { first = n; }
        });
        guardFrom(first);
        return cur;
      });
    }
    // the heading with the count (no controls in it)
    if (head && nhead && !busy(head) && head.textContent !== nhead.textContent) {
      head.replaceWith(adopt(nhead));
    }
    cur.setAttribute("data-count", next.getAttribute("data-count") || "0");
    updateTitle();
  }

  // the "New" cue: an outline and a small label, both outside the layout
  // flow (nothing moves when they go)
  function markNew(card) {
    card.classList.add("live-new");
    var tag = document.createElement("span");
    tag.className = "live-new-tag";
    tag.textContent = "New";
    card.insertBefore(tag, card.firstChild);
    var done = false;
    function clear() {
      if (done) { return; }
      done = true;
      card.classList.remove("live-new");
      tag.remove();
    }
    card.addEventListener("pointerenter", function () { setTimeout(clear, 1500); }, { once: true });
    card.addEventListener("focusin", function () { setTimeout(clear, 1500); }, { once: true });
    setTimeout(clear, NEW_CUE_MS);
  }

  // rule 3: a card that is no longer pending, in place; badges from the
  // request's own fragment (given, or fetched here)
  function retire(card, fresh) {
    var id = card.getAttribute("data-rid");
    if (!ID_RE.test(id || "")) { return; }
    card.setAttribute("data-live-gone", "");
    card.classList.add("rw-gone");
    Array.prototype.forEach.call(card.querySelectorAll("button, input, select, textarea"), function (el) { el.disabled = true; });
    var line = document.createElement("p");
    line.className = "live-gone";
    line.setAttribute("role", "status");
    var txt = document.createElement("span");
    txt.textContent = "No longer pending – it was decided or expired elsewhere; nothing here can be approved any more.";
    var tidy = document.createElement("button");
    tidy.type = "button";
    tidy.className = "btn-small";
    tidy.textContent = "Tidy";
    tidy.addEventListener("click", function () { tidyCard(card); });
    line.appendChild(txt);
    line.appendChild(tidy);
    var after = card.nextElementSibling;
    stable(card, function () { (card.querySelector(".rw-foot") || card).appendChild(line); return card; });
    guardFrom(after);
    function badgesFrom(doc) {
      var b = doc.querySelector("article[data-rid=\"" + id + "\"] .rw-head .badges");
      var mine = card.querySelector(".rw-head .badges");
      if (b && mine) { mine.replaceWith(adopt(b)); }
    }
    if (fresh) { badgesFrom(fresh); return; }
    getFragment(RW_PATH + id + "?fragment=card").then(function (res) {
      if (!res) { return; }
      if (res.doc) { badgesFrom(res.doc); }
      else if (res.status === 404) { txt.textContent = "No longer pending, and no longer available to you."; }
    }).catch(function () {});
  }

  function tidyCard(card) {
    var after = card.nextElementSibling || (card.parentNode ? card.parentNode.nextElementSibling : null);
    var top = card.getBoundingClientRect();
    card.remove();
    if (top.bottom < 0) { window.scrollBy(0, -(top.bottom - top.top)); }
    guardFrom(after);
  }

  // ── history rows and event rows ───────────────────────────────────────
  var held = {};
  function scrolledPast(region) {
    if (region.getBoundingClientRect().top < 0) { return true; }
    var sb = region.querySelector(".table-wrap.scroll");
    return !!(sb && sb.scrollTop > 0);
  }

  // rows: history (keyed by request id, state updates in place, newly
  // finished requests at the top) and events (keyed per record, new ones at
  // the top); when the person has scrolled down, new rows wait behind a chip
  function applyRows(name, cur, next, contSel, rowSel, keyAttr, topOnly) {
    var cont = cur.querySelector(contSel), ncont = next.querySelector(contSel);
    if (!ncont) { return; }
    if (!cont) { replaceRegion(name, cur, next); return; }
    var have = {};
    kids(cont, rowSel).forEach(function (r) { have[r.getAttribute(keyAttr)] = r; });
    var fresh = [], matched = false;
    kids(ncont, rowSel).forEach(function (r) {
      var old = have[r.getAttribute(keyAttr)];
      if (!old) {
        if (!topOnly || !matched) { fresh.push(r); }
        return;
      }
      matched = true;
      if (keyAttr === "data-rid" && old.getAttribute("data-state") !== r.getAttribute("data-state")) {
        if (busy(old)) { later(name, old); return; }
        var n = stable(old, function () { return replaceKeepingOpen(old, r); });
        guardFrom(n);
      }
    });
    held[name] = fresh;
    if (!fresh.length) { chip(); return; }
    if (scrolledPast(cur)) { chip(); return; }
    flush(name);
  }

  function flush(name) {
    var rows = held[name] || [];
    held[name] = [];
    var cur = regionOf(document, name);
    if (!cur || !rows.length) { chip(); return; }
    var cont = cur.querySelector(name === "events" ? "tbody" : "ul.hist");
    var rowSel = name === "events" ? "tr[data-key]" : "li.hist-row";
    if (!cont) { chip(); return; }
    var anchor = kids(cont, rowSel)[0] || null, first = null;
    rows.forEach(function (r) {
      var n = adopt(r);
      cont.insertBefore(n, anchor);
      if (!first) { first = n; }
    });
    var cap = parseInt(cur.getAttribute("data-cap"), 10) || 0;
    if (cap > 0) {
      var all = kids(cont, rowSel);
      for (var i = all.length - 1; i >= cap; i--) {
        if (!busy(all[i]) && !all[i].querySelector("details[open]")) { all[i].remove(); }
      }
    }
    guardFrom(first);
    chip();
  }

  // a small fixed chip (outside the layout flow): "N new entries – jump to top"
  var chipEl = null;
  function chip() {
    var n = 0;
    Object.keys(held).forEach(function (k) { n += held[k].length; });
    if (!n) {
      if (chipEl) { chipEl.remove(); chipEl = null; }
      return;
    }
    if (!chipEl) {
      chipEl = document.createElement("button");
      chipEl.type = "button";
      chipEl.className = "live-chip";
      chipEl.addEventListener("click", function () {
        var target = null;
        Object.keys(held).forEach(function (k) {
          if (held[k].length) { target = target || regionOf(document, k); flush(k); }
        });
        if (target) {
          var sb = target.querySelector(".table-wrap.scroll");
          if (sb) { sb.scrollTop = 0; }
          target.scrollIntoView({ block: "start" });
        }
      });
      body.appendChild(chipEl);
    }
    chipEl.textContent = n + (n === 1 ? " new entry" : " new entries") + " – jump to top";
  }
  window.addEventListener("scroll", function () {
    Object.keys(held).forEach(function (k) {
      var r = regionOf(document, k);
      if (held[k].length && r && !scrolledPast(r)) { flush(k); }
    });
  }, { passive: true });

  // ── your access ───────────────────────────────────────────────────────
  function applyAccess(cur, next) {
    if (busy(cur)) { later("access", cur); return; }
    var otp = cur.querySelector("input[name=\"otp\"]");
    if (otp && otp.value) { return; } // never clear what the person typed
    if (cur.className === next.className && cur.textContent === next.textContent) { return; }
    var n = stable(cur, function () { return replaceKeepingOpen(cur, next); });
    guardFrom(n);
  }

  // ── a request's own page ──────────────────────────────────────────────
  function applyCard(cur, next) {
    var c = cur.querySelector("article[data-rid]"), n = next.querySelector("article[data-rid]");
    if (!c || !n) { return; }
    var state = n.getAttribute("data-state");
    if (c.getAttribute("data-state") === state && c.getAttribute("data-results") === n.getAttribute("data-results")) { return; }
    if (busy(c)) { later("card", c); return; }
    if (c.getAttribute("data-state") === "pending" && !c.hasAttribute("data-live-gone")) {
      retire(c, next);
      if (state !== "running") { return; }
    } else {
      var r = stable(c, function () { return replaceKeepingOpen(c, n); });
      guardFrom(r);
    }
    var note = document.querySelector("[data-live-running]");
    if (note && state !== "running") { note.textContent = ""; }
  }

  // ── the stream ────────────────────────────────────────────────────────
  var es = null, ended = false, waitTimer = null;
  var since = body.getAttribute("data-live-since") || "";

  function onChange(d) {
    var kinds = Array.isArray(d.kinds) ? d.kinds : [];
    var ids = Array.isArray(d.ids) ? d.ids : [];
    var myId = null;
    if (page === "request") {
      var a = document.querySelector("[data-region=\"card\"] article[data-rid]");
      myId = a ? a.getAttribute("data-rid") : null;
    }
    Object.keys(REGIONS).forEach(function (name) {
      var hit = d.resync === true || REGIONS[name].some(function (k) { return kinds.indexOf(k) >= 0; });
      if (!hit) { return; }
      if (myId && d.resync !== true && d.all !== true && ids.indexOf(myId) < 0) { return; }
      schedule(name);
    });
  }

  function endedWith(reason) {
    ended = true;
    if (es) { es.close(); }
    if (reason === "signed-out") { signedOut(); }
    else if (reason === "superseded") { indicate("off", "paused (too many open pages) – reload"); }
    else { indicate("off", "offline – reload"); }
  }

  // the stream closed for good without saying why: signed out, or offline?
  function probe() {
    getFragment(fragURL(Object.keys(REGIONS)[0])).then(function (res) {
      if (res && !signedOutShown) { indicate("off", "offline – reload"); }
    }).catch(function () { indicate("off", "offline – reload"); });
  }

  function connect() {
    es = new EventSource(LIVE_PATH + "?since=" + encodeURIComponent(since));
    es.addEventListener("hello", function () {
      if (waitTimer) { clearTimeout(waitTimer); waitTimer = null; }
      indicate("on", "live");
    });
    es.addEventListener("change", function (ev) {
      var d;
      try { d = JSON.parse(ev.data); } catch (e) { return; }
      if (d && typeof d === "object") { onChange(d); }
    });
    es.addEventListener("end", function (ev) {
      var d = {};
      try { d = JSON.parse(ev.data) || {}; } catch (e) { d = {}; }
      endedWith(d.reason);
    });
    es.addEventListener("error", function () {
      if (ended || signedOutShown) { return; }
      if (es.readyState === EventSource.CLOSED) { ended = true; probe(); return; }
      // a planned reconnect takes a few seconds; say so only if it lasts
      if (!waitTimer) {
        waitTimer = setTimeout(function () {
          waitTimer = null;
          if (!ended && es.readyState !== EventSource.OPEN) { indicate("wait", "reconnecting…"); }
        }, WAIT_MS);
      }
    });
  }

  updateTitle();
  indicate("wait", "connecting…");
  connect();
})();
