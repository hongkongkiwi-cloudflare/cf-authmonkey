"use strict";

const csrf = document.getElementById("am-csrf").value;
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
  const o = {
    ...pubKey,
    challenge: b64ToBuf(pubKey.challenge),
    user: { ...pubKey.user, id: b64ToBuf(pubKey.user.id) },
  };
  if (o.excludeCredentials) {
    o.excludeCredentials = o.excludeCredentials.map((c) => ({
      ...c,
      id: b64ToBuf(c.id),
    }));
  }
  return o;
}

async function postJSON(url, body) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}

document.getElementById("am-register").addEventListener("click", async () => {
  try {
    const startForm = new URLSearchParams({ csrf });
    const start = await fetch("/account/passkeys/start", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: startForm,
    });
    const options = await start.json();
    const cred = await navigator.credentials.create({
      publicKey: publicKeyOptions(options.publicKey),
    });
    const payload = {
      state: options.state,
      credential: {
        id: cred.id,
        rawId: bufToB64(cred.rawId),
        type: cred.type,
        response: {
          attestationObject: bufToB64(cred.response.attestationObject),
          clientDataJSON: bufToB64(cred.response.clientDataJSON),
        },
      },
    };
    const done = await postJSON("/account/passkeys/finish", payload);
    if (done.status === 200) {
      location.href = "/account/passkeys";
      return;
    }
    status.textContent = "Registration failed (" + done.status + ").";
  } catch (e) {
    status.textContent = "Registration failed: " + e.message;
  }
});
