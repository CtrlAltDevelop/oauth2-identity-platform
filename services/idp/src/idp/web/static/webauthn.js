// Passkey (WebAuthn) ceremonies. Same-origin script: the CSP forbids anything inline.
(() => {
  const toBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
  const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  async function post(url, csrf, body) {
    const res = await fetch(url, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" }, body: body === undefined ? "{}" : JSON.stringify(body) });
    return res;
  }

  function show(message) {
    const el = document.getElementById("passkey-error");
    if (el) { el.textContent = message; el.hidden = false; }
  }

  async function login(button) {
    const csrf = button.dataset.csrf;
    const opts = await (await post("/login/passkey/options", csrf)).json();
    opts.challenge = toBytes(opts.challenge);
    (opts.allowCredentials || []).forEach((c) => { c.id = toBytes(c.id); });
    const cred = await navigator.credentials.get({ publicKey: opts });
    const r = cred.response;
    const res = await post("/login/passkey/verify", csrf, {
      id: cred.id, rawId: toB64(cred.rawId), type: cred.type, clientExtensionResults: {},
      response: { clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData), signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : null },
    });
    if (!res.ok) throw new Error("rejected");
    window.location.assign((await res.json()).next);
  }

  async function register(button) {
    const csrf = button.dataset.csrf;
    const name = document.getElementById("passkey-name")?.value || "Passkey";
    const opts = await (await post("/account/passkeys/options", csrf)).json();
    opts.challenge = toBytes(opts.challenge);
    opts.user.id = toBytes(opts.user.id);
    (opts.excludeCredentials || []).forEach((c) => { c.id = toBytes(c.id); });
    const cred = await navigator.credentials.create({ publicKey: opts });
    const r = cred.response;
    const res = await post("/account/passkeys/register", csrf, {
      name, credential: {
        id: cred.id, rawId: toB64(cred.rawId), type: cred.type, clientExtensionResults: {},
        response: { clientDataJSON: toB64(r.clientDataJSON), attestationObject: toB64(r.attestationObject), transports: r.getTransports ? r.getTransports() : [] },
      },
    });
    if (!res.ok) throw new Error("rejected");
    window.location.assign(button.dataset.next || "/account/security");
  }

  const wire = (selector, handler, failure) => document.querySelectorAll(selector).forEach((button) => {
    button.addEventListener("click", async () => {
      if (!window.PublicKeyCredential) { show("This browser does not support passkeys."); return; }
      try { await handler(button); } catch (e) { show(failure); }
    });
  });
  wire("[data-passkey-login]", login, "Passkey sign-in did not work. Try another method.");
  wire("[data-passkey-register]", register, "Could not add the passkey.");
})();
