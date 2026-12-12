"use strict";
// LabLink Gate pages: passkey registration, request approval, PRF test.
const b64u = {
  dec(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); const pad = s.length % 4 ? "=".repeat(4 - s.length % 4) : "";
           return Uint8Array.from(atob(s + pad), c => c.charCodeAt(0)); },
  enc(buf) { let s = ""; new Uint8Array(buf).forEach(b => { s += String.fromCharCode(b); });
             return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); },
};
const $ = id => document.getElementById(id);
function status(text, kind) { const el = $("status"); el.textContent = text; el.className = kind || ""; }

async function post(url, body) {
  const resp = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
                                  body: JSON.stringify(body || {}) });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
  return data;
}

function creationOptions(o) {
  o.challenge = b64u.dec(o.challenge);
  o.user.id = b64u.dec(o.user.id);
  (o.excludeCredentials || []).forEach(c => { c.id = b64u.dec(c.id); });
  return o;
}
function requestOptions(o) {
  o.challenge = b64u.dec(o.challenge);
  (o.allowCredentials || []).forEach(c => { c.id = b64u.dec(c.id); });
  return o;
}
function credentialJSON(cred) {
  const r = cred.response, out = { id: cred.id, rawId: b64u.enc(cred.rawId), type: cred.type,
    clientExtensionResults: {}, response: { clientDataJSON: b64u.enc(r.clientDataJSON) } };
  if (cred.authenticatorAttachment) out.authenticatorAttachment = cred.authenticatorAttachment;
  if (r.attestationObject) {
    out.response.attestationObject = b64u.enc(r.attestationObject);
    if (r.getTransports) out.response.transports = r.getTransports();
  } else {
    out.response.authenticatorData = b64u.enc(r.authenticatorData);
    out.response.signature = b64u.enc(r.signature);
    if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle);
  }
  return out;  // extension outputs (PRF) are deliberately NOT copied
}

async function setupPage() {
  $("go").onclick = async () => {
    const token = $("token").value.trim(), name = $("name").value.trim();
    try {
      $("go").disabled = true; status("Waiting for passkey…");
      const options = creationOptions(await post("/v1/register/options", { token }));
      options.extensions = { prf: {} };
      const cred = await navigator.credentials.create({ publicKey: options });
      const ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
      const prf = ext.prf ? !!ext.prf.enabled : null;
      const res = await post("/v1/register", { token, name, credential: credentialJSON(cred), prf_enabled: prf });
      status(`Passkey "${res.name}" registered. PRF at registration: ${prf === null ? "not reported" : (prf ? "enabled" : "not enabled")}.`, "good");
    } catch (e) { status("Failed: " + e.message, "bad"); $("go").disabled = false; }
  };
}

async function approvePage() {
  const id = document.body.dataset.request, words = document.body.dataset.words;
  const hoursPicked = () => (document.querySelector("input[name=hours]:checked") || {}).value || "24";
  async function decideSSO(decision) {
    try {
      $("approve").disabled = $("deny").disabled = true;
      status(decision === "deny" ? "Opening the sign-in to DENY this request…" : "Opening the sign-in…",
             decision === "deny" ? "bad" : "");
      const res = await post(`/v1/approve/${id}/sso`, { decision, hours: hoursPicked(), words });
      window.location.assign(res.redirect);
    } catch (e) { status("Failed: " + e.message, "bad"); $("approve").disabled = $("deny").disabled = false; }
  }
  async function decide(decision) {
    if (document.body.dataset.sso === "1") return decideSSO(decision);
    try {
      $("approve").disabled = $("deny").disabled = true;
      status(decision === "deny" ? "Tap your passkey to DENY this request…" : "Waiting for passkey…",
             decision === "deny" ? "bad" : "");
      const options = requestOptions(await post(`/v1/approve/${id}/options`));
      const cred = await navigator.credentials.get({ publicKey: options });
      const hours = (document.querySelector("input[name=hours]:checked") || {}).value || "24";
      const res = await post(`/v1/approve/${id}`, { decision, hours, words, credential: credentialJSON(cred) });
      $("state").textContent = res.state;
      status(res.state === "approved" ? `Approved for ${res.hours} h. The device picks it up now.`
             : "Denied — this request was refused and no access was granted.",
             res.state === "approved" ? "good" : "bad");
    } catch (e) { status("Failed: " + e.message, "bad"); $("approve").disabled = $("deny").disabled = false; }
  }
  if ($("approve")) { $("approve").onclick = () => decide("approve"); $("deny").onclick = () => decide("deny"); }
}

async function prfPage() {
  const salt = b64u.dec(document.body.dataset.salt);
  $("go").onclick = async () => {
    try {
      $("go").disabled = true; status("Waiting for passkey…");
      const options = requestOptions(await post("/v1/prf-test/options"));
      options.extensions = { prf: { eval: { first: salt } } };
      const cred = await navigator.credentials.get({ publicKey: options });
      const ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
      const first = ext.prf && ext.prf.results && ext.prf.results.first;
      const length = first ? first.byteLength : 0;
      const res = await post("/v1/prf-test", { credential: credentialJSON(cred), prf_present: !!first, prf_length: length });
      status(res.works ? "PRF WORKS: this passkey returned a 32-byte secret." :
             `PRF not available (present=${res.present}, length=${res.length}).`, res.works ? "good" : "bad");
    } catch (e) { status("Failed: " + e.message, "bad"); }
    $("go").disabled = false;
  };
}

({ setup: setupPage, approve: approvePage, prf: prfPage }[document.body.dataset.page] || (() => {}))();
