/**
 * Standalone WebAuthn helper module (zero DOM or backend-URL dependencies).
 * Works in both browsers (<script src="webauthn.js">) and Node.js (require('./webauthn.js')).
 */
const WebAuthnHelper = (() => {
  /** Check whether WebAuthn is available in the current secure context. */
  function isSupported() {
    return Boolean(
      typeof window !== 'undefined' &&
        window.PublicKeyCredential &&
        typeof navigator !== 'undefined' &&
        navigator.credentials
    );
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

  /** Format 16 raw bytes into a canonical lowercase UUID string (e.g. AAGUID). */
  function formatUuid(bytes) {
    if (!bytes || bytes.length !== 16) return null;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  /** Minimal CBOR decoder for WebAuthn attestationObject structures. */
  function decodeCbor(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let offset = 0;

    function readUint(additionalInfo) {
      if (additionalInfo < 24) return additionalInfo;
      if (additionalInfo === 24) {
        const val = view.getUint8(offset);
        offset += 1;
        return val;
      }
      if (additionalInfo === 25) {
        const val = view.getUint16(offset, false);
        offset += 2;
        return val;
      }
      if (additionalInfo === 26) {
        const val = view.getUint32(offset, false);
        offset += 4;
        return val;
      }
      if (additionalInfo === 27) {
        const high = view.getUint32(offset, false);
        const low = view.getUint32(offset + 4, false);
        offset += 8;
        return high * 2 ** 32 + low;
      }
      throw new Error(`Unsupported CBOR additionalInfo: ${additionalInfo}`);
    }

    function readItem() {
      const initial = bytes[offset];
      offset += 1;
      const majorType = initial >> 5;
      const ai = initial & 0x1f;

      if (majorType === 0) return readUint(ai);
      if (majorType === 1) return -1 - readUint(ai);

      if (majorType === 2) {
        if (ai === 31) {
          const chunks = [];
          while (bytes[offset] !== 0xff) chunks.push(readItem());
          offset += 1;
          const total = chunks.reduce((sum, c) => sum + c.length, 0);
          const merged = new Uint8Array(total);
          let pos = 0;
          for (const c of chunks) {
            merged.set(c, pos);
            pos += c.length;
          }
          return merged;
        }
        const len = readUint(ai);
        const slice = bytes.slice(offset, offset + len);
        offset += len;
        return slice;
      }

      if (majorType === 3) {
        const decoder = new TextDecoder();
        if (ai === 31) {
          let str = '';
          while (bytes[offset] !== 0xff) str += readItem();
          offset += 1;
          return str;
        }
        const len = readUint(ai);
        const slice = bytes.subarray(offset, offset + len);
        offset += len;
        return decoder.decode(slice);
      }

      if (majorType === 4) {
        const arr = [];
        if (ai === 31) {
          while (bytes[offset] !== 0xff) arr.push(readItem());
          offset += 1;
          return arr;
        }
        const len = readUint(ai);
        for (let i = 0; i < len; i += 1) arr.push(readItem());
        return arr;
      }

      if (majorType === 5) {
        const obj = {};
        if (ai === 31) {
          while (bytes[offset] !== 0xff) {
            const k = readItem();
            obj[k] = readItem();
          }
          offset += 1;
          return obj;
        }
        const len = readUint(ai);
        for (let i = 0; i < len; i += 1) {
          const k = readItem();
          obj[k] = readItem();
        }
        return obj;
      }

      if (majorType === 6) {
        readUint(ai);
        return readItem();
      }

      if (majorType === 7) {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22) return null;
        if (ai === 23) return undefined;
        if (ai === 24) {
          const val = bytes[offset];
          offset += 1;
          return val;
        }
        if (ai === 25) {
          offset += 2;
          return null;
        }
        if (ai === 26) {
          const val = view.getFloat32(offset, false);
          offset += 4;
          return val;
        }
        if (ai === 27) {
          const val = view.getFloat64(offset, false);
          offset += 8;
          return val;
        }
      }

      throw new Error(`Unsupported CBOR majorType=${majorType} ai=${ai}`);
    }

    return readItem();
  }

  /**
   * Extract AAGUID, flags, attestation format, and vendor-cert presence from a
   * base64url or Uint8Array attestationObject returned by navigator.credentials.create().
   */
  function parseAttestationObject(attestationInput) {
    const raw =
      typeof attestationInput === 'string'
        ? fromBase64Url(attestationInput)
        : new Uint8Array(attestationInput);
    const decoded = decodeCbor(raw);
    const authData = decoded.authData;
    if (!authData || authData.length < 37) {
      throw new Error('Invalid authenticatorData inside attestationObject.');
    }

    const flagsByte = authData[32];
    const flags = {
      userPresent: Boolean(flagsByte & 0x01),
      userVerified: Boolean(flagsByte & 0x04),
      attestedCredentialData: Boolean(flagsByte & 0x40),
      extensionData: Boolean(flagsByte & 0x80),
    };

    const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
    const signCount = view.getUint32(33, false);

    let aaguid = null;
    let aaguidNonZero = false;
    let credentialIdLength = null;

    if (flags.attestedCredentialData && authData.length >= 55) {
      const aaguidBytes = authData.subarray(37, 53);
      aaguid = formatUuid(aaguidBytes);
      aaguidNonZero = aaguidBytes.some((b) => b !== 0);
      credentialIdLength = view.getUint16(53, false);
    }

    const attStmt = decoded.attStmt || {};
    const x5cCount = Array.isArray(attStmt.x5c) ? attStmt.x5c.length : 0;

    return {
      fmt: decoded.fmt || 'unknown',
      flags,
      signCount,
      aaguid,
      aaguidNonZero,
      credentialIdLength,
      hasVendorCert: x5cCount > 0,
      vendorCertCount: x5cCount,
    };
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
    formatUuid,
    decodeCbor,
    parseAttestationObject,
    prepareRequestOptions,
    prepareCreateOptions,
    serializeAssertion,
    serializeAttestation,
    getAssertion,
    createCredential,
  };
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = WebAuthnHelper;
}
