// agent-gate UI helper: wires the passkey buttons. Served as a static
// same-origin file (CSP script-src 'self'); no inline scripts, no inline
// event handlers, no eval. Needs passkey.js (window.agentGatePasskey).
//
// A button with data-passkey-approve or data-passkey-register names its form
// (data-form), the begin URL (data-begin) and the hidden field that receives
// the authenticator's response (data-field). On click: POST the form's CSRF
// token to the begin URL (the server keeps the ceremony state in the
// session and answers with the WebAuthn options), run the ceremony, put the
// response into the field and submit the form.
(function () {
  "use strict";

  function setStatus(btn, msg) {
    const form = document.getElementById(btn.getAttribute("data-form"));
    const s = form ? form.querySelector("[data-status]") : null;
    if (s) { s.textContent = msg; }
  }

  // The status after a ceremony that failed. NotAllowedError is the browser's
  // answer to a passkey prompt that was closed or left to time out: the person
  // knows that, and the browser's sentence only puzzles – nothing is shown.
  function notDone(err) {
    if (err && err.name === "NotAllowedError") { return ""; }
    return "not done: " + (err && err.message ? err.message : String(err));
  }

  async function begin(url, form) {
    // the form's own fields (what the ceremony is for: the person, the
    // passkey, the recovery confirmation), never a response or a PRF output
    const body = new URLSearchParams();
    new FormData(form).forEach(function (v, k) {
      if (typeof v === "string" && k !== "passkey" && k !== "prf" && k !== "response" && k !== "otp") { body.set(k, v); }
    });
    const r = await fetch(url, {
      method: "POST", body: body, credentials: "same-origin",
      headers: { "Accept": "application/json" }
    });
    const text = await r.text();
    if (!r.ok) {
      let msg = "refused";
      // the begin routes answer JSON; a refusal before them (session, form
      // token, origin) is an HTML page, of which only the status is shown
      try { msg = JSON.parse(text).error || msg; } catch (e) { msg = "refused (HTTP " + r.status + ") – reload the page"; }
      throw new Error(msg);
    }
    return text;
  }

  // The listener is delegated (one on the document, as for unlock below): the
  // live updates replace cards – a pending request's card arrives after the
  // page loaded, and its own page re-renders its region – and a listener
  // bound to the buttons present at load would leave the new ones dead.
  function wire(selector, run) {
    document.addEventListener("click", async function (e) {
      const btn = e.target.closest ? e.target.closest(selector) : null;
      if (!btn || btn.disabled) { return; }
      {
        const form = document.getElementById(btn.getAttribute("data-form"));
        if (!form) { return; }
        if (!window.PublicKeyCredential || !window.agentGatePasskey) {
          setStatus(btn, "this browser does not support passkeys");
          return;
        }
        // a field the form requires (the OTP where an approval loads a key
        // from Passbolt) is filled before the ceremony
        const otp = form.elements.otp;
        if (otp && otp.required && otp.reportValidity && !otp.reportValidity()) { return; }
        // data-confirm: a question asked before the ceremony; the answer
        // "yes" goes into the form field named by data-confirm-field.
        const q = btn.getAttribute("data-confirm");
        if (q) {
          if (!window.confirm(q)) { return; }
          const f = form.elements[btn.getAttribute("data-confirm-field")];
          if (f) { f.value = "yes"; }
        }
        btn.disabled = true;
        setStatus(btn, "waiting for your passkey…");
        try {
          const options = await begin(btn.getAttribute("data-begin"), form);
          const value = await run(options, form);
          // a live update may have replaced the card (and this form) meanwhile
          const f = form.isConnected ? form : (document.getElementById(btn.getAttribute("data-form")) || form);
          if (f !== form) {
            f.querySelectorAll("input[type=hidden]").forEach(function (i) {
              const o = form.elements[i.name];
              if (o && o.value && !i.value) { i.value = o.value; }
            });
          }
          f.elements[btn.getAttribute("data-field")].value = value;
          f.submit();
        } catch (err) {
          setStatus(btn, notDone(err));
          btn.disabled = false;
        }
      }
    });
  }

  // Vault ceremonies (the gate's own secret store): a button with
  // data-passkey-unlock works like the buttons above, but the ceremony also
  // returns the passkey's PRF output, which goes into the form's own "prf"
  // field next to the response; data-open is the button's choice of what the
  // activation opens, data-level how far it reaches (read-only or read +
  // write, 0007) – set before the begin, which binds the ceremony to it
  // (the finish must carry the same level). The listener is delegated:
  // the dashboard's access card is replaced by the live updates, and its
  // new buttons must work too.
  //
  // Where the gate also uses Passbolt, the form has a second step
  // ([data-otp-step], hidden): after the passkey the buttons give way to the
  // OTP field, and the person submits the form with the code – passkey first,
  // so the code is fresh when it reaches Passbolt. Nothing is sent before.
  // With "unlock without Passbolt" (store_only) ticked there is no such step.
  function wireUnlock() {
    document.addEventListener("click", async function (e) {
      const btn = e.target.closest ? e.target.closest("[data-passkey-unlock]") : null;
      if (!btn || btn.disabled) { return; }
      const form = document.getElementById(btn.getAttribute("data-form"));
      if (!form) { return; }
      if (!window.PublicKeyCredential || !window.agentGatePasskey) {
        setStatus(btn, "this browser does not support passkeys");
        return;
      }
      const buttons = form.querySelectorAll("button[data-passkey-unlock]");
      buttons.forEach(function (b) { b.disabled = true; });
      setStatus(btn, "waiting for your passkey…");
      // the level goes with the begin: the gate binds the ceremony to it,
      // and the finish must carry the same one
      if (btn.hasAttribute("data-level") && form.elements.level) { form.elements.level.value = btn.getAttribute("data-level"); }
      // so does the choice to leave Passbolt out, as it is at the begin
      const storeOnly = !!(form.elements.store_only && form.elements.store_only.checked);
      try {
        const options = await begin(btn.getAttribute("data-begin"), form);
        const out = await window.agentGatePasskey.unlock(options);
        // a live update may have replaced the card (and this form) meanwhile
        const f = form.isConnected ? form : (document.getElementById(btn.getAttribute("data-form")) || form);
        if (f !== form && form.elements.ttl && f.elements.ttl) { f.elements.ttl.value = form.elements.ttl.value; }
        f.elements.response.value = out.response;
        f.elements.prf.value = out.prf;
        if (btn.hasAttribute("data-open") && f.elements.open) { f.elements.open.value = btn.getAttribute("data-open"); }
        if (form.elements.level && f.elements.level) { f.elements.level.value = form.elements.level.value; }
        if (f !== form && form.elements.closed && f.elements.closed) { f.elements.closed.checked = form.elements.closed.checked; }
        if (f.elements.store_only) { f.elements.store_only.checked = storeOnly; }
        const step = f.querySelectorAll("[data-otp-step]");
        if (step.length && f.elements.otp && !storeOnly) {
          f.querySelectorAll("[data-passkey-unlock], [data-unlock-step]").forEach(function (el) { el.hidden = true; });
          step.forEach(function (el) {
            el.hidden = false;
            el.disabled = false;
            el.querySelectorAll("input").forEach(function (i) { i.disabled = false; });
          });
          const s = f.querySelector("[data-status]");
          if (s) { s.textContent = "passkey accepted – now enter the one-time password from your Passbolt"; }
          f.elements.otp.focus();
          return; // the person submits the form with the code
        }
        if (f.requestSubmit) { f.requestSubmit(); } else { f.submit(); }
      } catch (err) {
        setStatus(btn, notDone(err));
        buttons.forEach(function (b) { b.disabled = false; });
      }
    });
  }

  // Times: <time class="lt" datetime="…"> arrives in the gate's local time
  // (no offset) and is shown in the browser's local time; the gate's value
  // with its offset stays in the title. Rows the live script inserts later
  // are converted too.
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function localize() {
    document.querySelectorAll("time.lt[datetime]:not([data-local])").forEach(function (el) {
      const d = new Date(el.getAttribute("datetime"));
      if (isNaN(d.getTime())) { return; }
      const hm = pad(d.getHours()) + ":" + pad(d.getMinutes());
      el.textContent = el.getAttribute("data-fmt") === "hm" ? hm
        : d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + hm + ":" + pad(d.getSeconds());
      el.setAttribute("data-local", "");
    });
  }

  // Event rows are one line each; a click (or Enter / Space) shows the
  // whole record. Selecting text in a row does not toggle it.
  function toggleRow(tr) {
    const open = tr.classList.toggle("ev-open");
    tr.setAttribute("aria-expanded", open ? "true" : "false");
  }
  function eventRows() {
    document.addEventListener("click", function (e) {
      const tr = e.target.closest ? e.target.closest("tr.ev-row") : null;
      if (!tr || e.target.closest("a, button")) { return; }
      if (window.getSelection && String(window.getSelection()) !== "") { return; }
      toggleRow(tr);
    });
    document.addEventListener("keydown", function (e) {
      const tr = e.target;
      if (!tr.classList || !tr.classList.contains("ev-row")) { return; }
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleRow(tr); }
    });
  }

  // UNLOCK: when the form is submitted (after the passkey, and the OTP where
  // Passbolt is used) its buttons are disabled at once – the choice of the
  // clicked button is kept in a hidden field – and a modal dialog covers the
  // page, showing how far the activation is (GET data-progress, or
  // <form action>/progress, polled) until the gate answers with the next page.
  var STAGES = {
    start: "Starting…",
    queue: "Waiting for another person's unlock to finish…",
    open: "Opening the secret store with your passkey…",
    login: "Signing in to Passbolt and checking your one-time password…",
    list: "Listing the keys in the gate's Passbolt folder…",
    fetch: "Loading and decrypting the keys…"
  };
  function unlockDialog(form) {
    var dlg = document.querySelector("[data-unlock-dialog]");
    if (!dlg) { return; }
    if (dlg.parentNode !== document.body) { document.body.appendChild(dlg); } // out of the live region
    var msg = dlg.querySelector(".busy-msg"), bar = dlg.querySelector(".busy-bar"), fill = dlg.querySelector("[data-bar]");
    dlg.hidden = false;
    bar.classList.add("indeterminate");
    var url = form.getAttribute("data-progress") || (form.action.replace(/\/$/, "") + "/progress"), stopped = false, seen = false;
    async function poll() {
      if (stopped || dlg.hidden) { return; }
      try {
        var r = await fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" }, cache: "no-store" });
        var p = await r.json();
        if (p.running) {
          seen = true;
          var text = STAGES[p.stage] || STAGES.start;
          if (p.stage === "fetch" && p.total > 0) {
            text += " " + p.done + " / " + p.total;
            bar.classList.remove("indeterminate");
            fill.style.width = Math.round(100 * p.done / p.total) + "%";
          } else {
            bar.classList.add("indeterminate");
            fill.style.width = "";
          }
          msg.textContent = text;
        } else if (seen) {
          msg.textContent = "Done – loading the page…";
        }
      } catch (e) { /* the next page is on its way, or a blip: keep polling */ }
      setTimeout(poll, 400);
    }
    setTimeout(poll, 150);
    // back/forward cache: the restored page must not stay covered
    window.addEventListener("pageshow", function (e) {
      if (e.persisted) { stopped = true; dlg.hidden = true; form.removeAttribute("data-sent"); form.querySelectorAll("button").forEach(function (b) { b.disabled = false; }); }
    }, { once: true });
  }
  function busyForms() {
    document.addEventListener("submit", function (e) {
      var form = e.target;
      if (!form || !form.classList) { return; }
      var unlock = form.classList.contains("unlock-form"), toggle = form.classList.contains("t-toggle");
      if (!unlock && !toggle) { return; }
      if (form.hasAttribute("data-sent")) { e.preventDefault(); return; } // a second click
      var sub = e.submitter;
      if (sub && sub.name) { // a disabled button is not submitted: keep its value
        var h = document.createElement("input");
        h.type = "hidden"; h.name = sub.name; h.value = sub.value;
        form.querySelectorAll("input[type=hidden][name=\"" + sub.name + "\"]").forEach(function (o) { o.remove(); });
        form.appendChild(h);
      }
      form.setAttribute("data-sent", "");
      setTimeout(function () { form.querySelectorAll("button").forEach(function (b) { b.disabled = true; }); }, 0);
      if (unlock) { unlockDialog(form); }
    });
  }

  function init() {
    busyForms();
    // A gesture with a passkey that holds the gate's secret store: the
    // options ask for the PRF, whose output goes into the form's "prf" field
    // (the gate opens the store key with it to check the passkey holds it).
    wire("[data-passkey-approve]", async function (o, form) {
      const pk = JSON.parse(o).publicKey;
      if (pk && pk.extensions && pk.extensions.prf && form.elements.prf) {
        const out = await window.agentGatePasskey.unlock(o);
        form.elements.prf.value = out.prf;
        return out.response;
      }
      return window.agentGatePasskey.approve(o);
    });

    wire("[data-passkey-register]", function (o) { return window.agentGatePasskey.register(o); });
    wireUnlock();
    localize();
    if (window.MutationObserver) { new MutationObserver(localize).observe(document.body, { childList: true, subtree: true }); }
    eventRows();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
