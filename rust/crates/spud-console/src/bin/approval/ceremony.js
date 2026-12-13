'use strict';
const el = id => document.getElementById(id);
const encode = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const decode = text => {
  if (!/^[A-Za-z0-9_-]+$/.test(text) || text.length > 4096) throw Error('Invalid base64url');
  const raw = Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4-text.length%4)%4)), c => c.charCodeAt(0));
  if (encode(raw) !== text) throw Error('Noncanonical base64url');
  return raw;
};
const status = message => { el('status').textContent = message; };
let pending;
el('load').addEventListener('click', async () => {
  pending = undefined; el('approve').disabled = true;
  try {
    const response = await fetch('/pending', {cache:'no-store', credentials:'omit'});
    if (!response.ok) throw Error('No executor request available');
    const p = await response.json();
    if (p.origin !== location.origin || !p.manifest || !p.credentials) throw Error('Request origin mismatch');
    // No HTML parsing. Names, descriptions and the complete exact manifest are text.
    el('action').textContent = JSON.stringify(p.manifest, null, 2) + '\nDigest: ' + p.digest;
    pending = p; el('approve').disabled = false;
  } catch (e) { el('action').textContent = 'No action loaded.'; status(e.message); }
});
el('approve').addEventListener('click', async () => {
  const p = pending; pending = undefined; el('approve').disabled = true;
  if (!p) return;
  try {
    if (Date.now()/1000 > p.manifest.not_after) throw Error('Request expired. Load a fresh action.');
    const credential = await navigator.credentials.get({publicKey:{challenge:decode(p.challenge), rpId:p.rp_id,
      allowCredentials:p.credentials.map(c => ({type:'public-key',id:decode(c.credential_id)})),
      userVerification:'required',timeout:60000}});
    const r = credential.response;
    const response = await fetch('/assertion', {method:'POST',cache:'no-store',credentials:'omit',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({credential_id:encode(credential.rawId),signature:encode(r.signature),authenticator_data:encode(r.authenticatorData),client_data_json:encode(r.clientDataJSON)})});
    status(await response.text());
  } catch (e) { status(e.message); }
});
el('register').addEventListener('click', async () => {
  el('output').value = '';
  try {
    const challenge = decode(el('challenge').value.trim());
    if (challenge.length < 32 || challenge.length > 64) throw Error('Use the node Shell challenge, 32 to 64 bytes.');
    const user = crypto.getRandomValues(new Uint8Array(32));
    const c = await navigator.credentials.create({publicKey:{challenge,rp:{id:location.hostname,name:'SpudGuard'},
      user:{id:user,name:'SpudGuard owner',displayName:'SpudGuard owner'},pubKeyCredParams:[{type:'public-key',alg:-7}],
      attestation:'none',authenticatorSelection:{userVerification:'required',residentKey:'discouraged'},timeout:60000}});
    el('output').value = JSON.stringify({credential_id:encode(c.rawId),client_data_json:encode(c.response.clientDataJSON),attestation_object:encode(c.response.attestationObject)});
    status('Registration only. Validate and pin manually in the node root Shell. Keep passkeys unavailable.');
  } catch (e) { status(e.message); }
});
el('copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(el('output').value); status('Copied one line.'); }
  catch (_) { el('output').select(); status('Select and copy the result.'); }
});
