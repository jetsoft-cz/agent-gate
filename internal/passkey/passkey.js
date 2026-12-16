// agent-gate passkey helper. Dependency-free, no inline handlers, no eval.
// Serve it as a static script (e.g. /admin/static/passkey.js) and call:
//   const json = await agentGatePasskey.register(optionsJSON); // BeginRegistration
//   const json = await agentGatePasskey.approve(optionsJSON);  // BeginApproval
//   const o = await agentGatePasskey.unlock(optionsJSON);      // BeginVault: { response, prf }
// then put json into a hidden form field and submit. Errors are thrown as
// Error objects (e.g. NotAllowedError when the user cancels).
(function (global) {
  "use strict";

  function b64urlToBuf(s) {
    s = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) { s += "="; }
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function parse(options) {
    const o = typeof options === "string" ? JSON.parse(options) : options;
    if (!o || !o.publicKey) { throw new Error("passkey: options without publicKey"); }
    return o.publicKey;
  }

  function descriptors(list) {
    return (list || []).map(function (d) {
      return { type: d.type, id: b64urlToBuf(d.id), transports: d.transports };
    });
  }

  // The client extension results as plain JSON. The PRF results are binary
  // (ArrayBuffer) and are key material: they never travel inside the
  // response JSON. Only "enabled" is kept; unlock() hands the output over
  // separately.
  function extensionResults(cred) {
    const all = cred.getClientExtensionResults() || {};
    const out = {};
    Object.keys(all).forEach(function (k) {
      if (k === "prf") {
        if (all.prf && typeof all.prf.enabled === "boolean") { out.prf = { enabled: all.prf.enabled }; }
      } else {
        out[k] = all[k];
      }
    });
    return out;
  }

  function prfInputs(ext) {
    if (!ext || !ext.prf || !ext.prf.eval) { return; }
    const ev = ext.prf.eval;
    if (ev.first) { ev.first = b64urlToBuf(ev.first); }
    if (ev.second) { ev.second = b64urlToBuf(ev.second); }
  }

  async function register(options) {
    const pk = parse(options);
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.user.id = b64urlToBuf(pk.user.id);
    pk.excludeCredentials = descriptors(pk.excludeCredentials);
    const cred = await navigator.credentials.create({ publicKey: pk });
    const r = cred.response;
    return JSON.stringify({
      id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      clientExtensionResults: extensionResults(cred),
      response: {
        clientDataJSON: bufToB64url(r.clientDataJSON),
        attestationObject: bufToB64url(r.attestationObject),
        transports: typeof r.getTransports === "function" ? r.getTransports() : undefined
      }
    });
  }

  async function approve(options) {
    const pk = parse(options);
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.allowCredentials = descriptors(pk.allowCredentials);
    const cred = await navigator.credentials.get({ publicKey: pk });
    const r = cred.response;
    return JSON.stringify({
      id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      clientExtensionResults: extensionResults(cred),
      response: {
        clientDataJSON: bufToB64url(r.clientDataJSON),
        authenticatorData: bufToB64url(r.authenticatorData),
        signature: bufToB64url(r.signature),
        userHandle: r.userHandle ? bufToB64url(r.userHandle) : undefined
      }
    });
  }

  // unlock runs an assertion that also evaluates the passkey's PRF (the
  // options of BeginVault carry the salt) and returns the response JSON and,
  // separately, the PRF output in base64url. The output is a key: it goes to
  // the gate in the form's own hidden field and nowhere else. A passkey or
  // browser without PRF cannot open the store – that is an error here.
  async function unlock(options) {
    const pk = parse(options);
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.allowCredentials = descriptors(pk.allowCredentials);
    prfInputs(pk.extensions);
    const cred = await navigator.credentials.get({ publicKey: pk });
    const r = cred.response;
    const ext = cred.getClientExtensionResults() || {};
    const first = ext.prf && ext.prf.results ? ext.prf.results.first : null;
    if (!first) {
      throw new Error("this passkey or browser does not support the PRF extension, which unlocking needs – use another passkey or browser");
    }
    return {
      response: JSON.stringify({
        id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type,
        authenticatorAttachment: cred.authenticatorAttachment || undefined,
        clientExtensionResults: {},
        response: {
          clientDataJSON: bufToB64url(r.clientDataJSON),
          authenticatorData: bufToB64url(r.authenticatorData),
          signature: bufToB64url(r.signature),
          userHandle: r.userHandle ? bufToB64url(r.userHandle) : undefined
        }
      }),
      prf: bufToB64url(first)
    };
  }

  global.agentGatePasskey = Object.freeze({ register: register, approve: approve, unlock: unlock });
})(window);
