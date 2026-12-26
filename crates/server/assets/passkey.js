// Sign in with a passkey. The page works without this script: it only reveals the
// passkey button when the browser has WebAuthn, runs the ceremony, and posts the
// answer with the same form. No third-party code, no inline script.
(() => {
  'use strict';
  const f = document.getElementById('passkey');
  if (!f || !window.PublicKeyCredential || !navigator.credentials) return;
  const b64 = (buf) => {
    let s = '';
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const status = f.querySelector('[role=status]');
  const button = f.querySelector('button');
  f.hidden = false;
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    status.hidden = true;
    button.disabled = true;
    try {
      const c = await navigator.credentials.get({
        publicKey: {
          challenge: unb64(f.dataset.challenge),
          rpId: f.dataset.rp,
          userVerification: 'required',
          timeout: 120000,
        },
      });
      const r = c.response;
      f.elements.credential.value = b64(c.rawId);
      f.elements.client_data.value = b64(r.clientDataJSON);
      f.elements.authenticator_data.value = b64(r.authenticatorData);
      f.elements.signature.value = b64(r.signature);
      f.elements.user_handle.value = r.userHandle ? b64(r.userHandle) : '';
      f.submit();
    } catch {
      status.hidden = false;
      button.disabled = false;
    }
  });
})();
