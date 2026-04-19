// WebAuthn helpers for base64url <-> ArrayBuffer
function base64urlToBuffer(str) {
  const padding = "=".repeat((4 - (str.length % 4)) % 4);
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/") + padding;
  const binary = atob(base64);
  const buffer = new ArrayBuffer(binary.length);
  const view = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    view[i] = binary.charCodeAt(i);
  }
  return buffer;
}

function bufferToBase64url(buffer) {
  const binary = String.fromCharCode(...new Uint8Array(buffer));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function preformatMakeCredReq(options) {
  options.challenge = base64urlToBuffer(options.challenge);
  if (options.user && options.user.id) {
    options.user.id = base64urlToBuffer(options.user.id);
  }
  if (options.excludeCredentials) {
    options.excludeCredentials = options.excludeCredentials.map((c) => ({
      ...c,
      id: base64urlToBuffer(c.id),
    }));
  }
  return options;
}

function preformatGetAssertReq(options) {
  options.challenge = base64urlToBuffer(options.challenge);
  if (options.allowCredentials) {
    options.allowCredentials = options.allowCredentials.map((c) => ({
      ...c,
      id: base64urlToBuffer(c.id),
    }));
  }
  return options;
}

function publicKeyCredentialToJSON(pkCred) {
  if (pkCred == null) return pkCred;
  if (pkCred instanceof Array) return pkCred.map(publicKeyCredentialToJSON);
  if (pkCred instanceof ArrayBuffer) return bufferToBase64url(pkCred);
  if (pkCred instanceof Object) {
    const obj = {};
    for (const key in pkCred) {
      obj[key] = publicKeyCredentialToJSON(pkCred[key]);
    }
    return obj;
  }
  return pkCred;
}

window.base64urlToBuffer = base64urlToBuffer;
window.bufferToBase64url = bufferToBase64url;
window.preformatMakeCredReq = preformatMakeCredReq;
window.preformatGetAssertReq = preformatGetAssertReq;
window.publicKeyCredentialToJSON = publicKeyCredentialToJSON;
