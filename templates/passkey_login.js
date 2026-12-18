"use strict";

const rd = document.getElementById("am-rd").value;
const status = document.getElementById("am-status");

function b64ToBuf(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

function bufToB64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function publicKeyOptions(pubKey) {
  return { ...pubKey, challenge: b64ToBuf(pubKey.challenge) };
}

document.getElementById("am-login").addEventListener("click", async () => {
  try {
    const start = await fetch("/login/passkey/start", { method: "POST" });
    const options = await start.json();
    const cred = await navigator.credentials.get({
      publicKey: publicKeyOptions(options.publicKey),
    });
    const payload = {
      state: options.state,
      credential: {
        id: cred.id,
        rawId: bufToB64(cred.rawId),
        type: cred.type,
        response: {
          authenticatorData: bufToB64(cred.response.authenticatorData),
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
          signature: bufToB64(cred.response.signature),
          userHandle: cred.response.userHandle
            ? bufToB64(cred.response.userHandle)
            : null,
        },
      },
    };
    const done = await fetch("/login/passkey/finish", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (done.status === 200) {
      let target = rd;
      try {
        const data = await done.json();
        if (data && data.redirect) target = data.redirect;
      } catch (_) {}
      location.href = target;
      return;
    }
    status.textContent = "Sign-in failed (" + done.status + ").";
  } catch (e) {
    status.textContent = "Sign-in failed: " + e.message;
  }
});
