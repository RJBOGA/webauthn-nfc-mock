/**
 * Standalone WebAuthn helper module (zero DOM or backend-URL dependencies).
 * Designed to be reused directly with any FIDO2 /begin and /complete backend.
 */
const WebAuthnHelper = (() => {
  /** Check whether WebAuthn is available in the current secure context. */
  function isSupported() {
    return Boolean(window.PublicKeyCredential && navigator.credentials);
  }

  /** Decode a base64url string into a Uint8Array for WebAuthn binary fields. */
  function fromBase64Url(base64url) {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  /** Encode an ArrayBuffer or Uint8Array into a base64url string for JSON APIs. */
  function toBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  /** Convert JSON PublicKeyCredentialRequestOptions from /begin into WebAuthn types. */
  function prepareRequestOptions(serverOptions) {
    return {
      ...serverOptions,
      challenge:
        typeof serverOptions.challenge === 'string'
          ? fromBase64Url(serverOptions.challenge)
          : serverOptions.challenge,
      allowCredentials: (serverOptions.allowCredentials || []).map((cred) => ({
        ...cred,
        id: typeof cred.id === 'string' ? fromBase64Url(cred.id) : cred.id,
      })),
    };
  }

  /** Convert JSON PublicKeyCredentialCreationOptions from /begin into WebAuthn types. */
  function prepareCreateOptions(serverOptions) {
    return {
      ...serverOptions,
      challenge:
        typeof serverOptions.challenge === 'string'
          ? fromBase64Url(serverOptions.challenge)
          : serverOptions.challenge,
      user: {
        ...serverOptions.user,
        id:
          typeof serverOptions.user.id === 'string'
            ? fromBase64Url(serverOptions.user.id)
            : serverOptions.user.id,
      },
      excludeCredentials: (serverOptions.excludeCredentials || []).map((cred) => ({
        ...cred,
        id: typeof cred.id === 'string' ? fromBase64Url(cred.id) : cred.id,
      })),
    };
  }

  /** Serialize a navigator.credentials.get() PublicKeyCredential for /complete. */
  function serializeAssertion(credential) {
    const response = {
      clientDataJSON: toBase64Url(credential.response.clientDataJSON),
      authenticatorData: toBase64Url(credential.response.authenticatorData),
      signature: toBase64Url(credential.response.signature),
    };
    if (credential.response.userHandle) {
      response.userHandle = toBase64Url(credential.response.userHandle);
    }
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      response,
    };
  }

  /** Serialize a navigator.credentials.create() PublicKeyCredential for /complete. */
  function serializeAttestation(credential) {
    const response = {
      clientDataJSON: toBase64Url(credential.response.clientDataJSON),
      attestationObject: toBase64Url(credential.response.attestationObject),
    };
    if (typeof credential.response.getTransports === 'function') {
      response.transports = credential.response.getTransports();
    }
    return {
      id: credential.id,
      rawId: toBase64Url(credential.rawId),
      type: credential.type,
      response,
    };
  }

  /** Run WebAuthn authentication (navigator.credentials.get) and return serialized JSON. */
  async function getAssertion(serverOptions, { signal } = {}) {
    const publicKey = prepareRequestOptions(serverOptions);
    const credential = await navigator.credentials.get({ publicKey, signal });
    return serializeAssertion(credential);
  }

  /** Run WebAuthn registration (navigator.credentials.create) and return serialized JSON. */
  async function createCredential(serverOptions, { signal } = {}) {
    const publicKey = prepareCreateOptions(serverOptions);
    const credential = await navigator.credentials.create({ publicKey, signal });
    return serializeAttestation(credential);
  }

  return {
    isSupported,
    fromBase64Url,
    toBase64Url,
    prepareRequestOptions,
    prepareCreateOptions,
    serializeAssertion,
    serializeAttestation,
    getAssertion,
    createCredential,
  };
})();
