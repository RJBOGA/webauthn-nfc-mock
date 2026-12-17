const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const WebAuthnHelper = require('./webauthn.js');

const PORT = 8080;
const TIMEOUT_MS = 15000;
const STATIC_FILES = {
  '/': { file: path.join(__dirname, 'index.html'), type: 'text/html; charset=utf-8' },
  '/index.html': { file: path.join(__dirname, 'index.html'), type: 'text/html; charset=utf-8' },
  '/webauthn.js': { file: path.join(__dirname, 'webauthn.js'), type: 'application/javascript; charset=utf-8' },
  '/app.js': { file: path.join(__dirname, 'app.js'), type: 'application/javascript; charset=utf-8' },
};

// In-memory store of active/completed mock FIDO challenges
const sessions = new Map();

function toBase64Url(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1e6) {
        reject(new Error('Payload too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  const staticAsset = req.method === 'GET' ? STATIC_FILES[url.pathname] : null;
  if (staticAsset) {
    fs.readFile(staticAsset.file, 'utf8', (err, content) => {
      if (err) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end(`Failed to load ${path.basename(staticAsset.file)}`);
        return;
      }
      res.writeHead(200, {
        'Content-Type': staticAsset.type,
        'Cache-Control': 'no-store',
      });
      res.end(content);
    });
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/fido/begin') {
    let body = {};
    try {
      body = await readJsonBody(req);
    } catch (_) {
      body = {};
    }
    const attempt = Number(body.attempt) || 1;
    const action = body.action === 'authenticate' ? 'authenticate' : 'register';
    const sessionId = crypto.randomUUID();
    const challenge = toBase64Url(crypto.randomBytes(32));
    const hostHeader = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost').split(',')[0].trim();
    const rpId = hostHeader.split(':')[0];

    const publicKeyOptions =
      action === 'register'
        ? {
            challenge,
            rp: { name: 'WebAuthn NFC Mock', id: rpId },
            user: {
              id: toBase64Url(crypto.randomBytes(16)),
              name: 'arculus-probe@example.com',
              displayName: 'Arculus Probe',
            },
            pubKeyCredParams: [
              { type: 'public-key', alg: -7 },
              { type: 'public-key', alg: -257 },
            ],
            authenticatorSelection: {
              authenticatorAttachment: 'cross-platform',
              userVerification: 'discouraged',
              residentKey: 'discouraged',
            },
            attestation: 'direct',
            timeout: TIMEOUT_MS,
          }
        : {
            challenge,
            rpId,
            timeout: TIMEOUT_MS,
            userVerification: 'discouraged',
            hints: ['security-key'],
            allowCredentials: [
              {
                type: 'public-key',
                id: toBase64Url(crypto.randomBytes(32)),
                transports: ['nfc'],
              },
            ],
          };

    sessions.set(sessionId, {
      sessionId,
      attempt,
      action,
      challenge,
      rpId,
      createdAt: new Date().toISOString(),
      expiresAt: Date.now() + TIMEOUT_MS,
      status: 'pending',
    });

    console.log(`[BEGIN] action=${action} attempt=${attempt} session=${sessionId} rpId=${rpId} challenge=${challenge}`);

    sendJson(res, 200, {
      sessionId,
      action,
      attempt,
      timeoutMs: TIMEOUT_MS,
      publicKeyOptions,
    });
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/fido/complete') {
    try {
      const payload = await readJsonBody(req);
      const session = sessions.get(payload.sessionId);

      if (!session) {
        sendJson(res, 404, {
          ok: false,
          outcome: 'unknown_session',
          message: 'Session ID not found on mock FIDO server.',
        });
        return;
      }

      const expired = Date.now() > session.expiresAt;
      let hardwareInfo = null;
      let clientChallengeMatched = null;

      if (payload.response && payload.response.clientDataJSON) {
        try {
          const clientData = JSON.parse(
            Buffer.from(WebAuthnHelper.fromBase64Url(payload.response.clientDataJSON)).toString('utf8')
          );
          clientChallengeMatched = clientData.challenge === session.challenge;
        } catch (_) {
          clientChallengeMatched = false;
        }
      }

      if (payload.response && payload.response.attestationObject) {
        try {
          const parsed = WebAuthnHelper.parseAttestationObject(payload.response.attestationObject);
          hardwareInfo = {
            ...parsed,
            transports: payload.response.transports || [],
            credentialId: payload.credentialId || null,
          };
        } catch (parseErr) {
          hardwareInfo = { parseError: parseErr.message };
        }
      }

      // Even when a real card responds to registration, mock server logs hardware identification
      // while marking challenge/signature validation as failed/unverified (no real FIDO root validation).
      const hasHardwareTap = Boolean(hardwareInfo && !hardwareInfo.parseError);
      const outcome = hasHardwareTap
        ? 'hardware_detected_mock_failed'
        : payload.status || (expired ? 'timeout' : 'error');

      session.status = outcome;
      session.completedAt = new Date().toISOString();
      session.clientOutcome = payload;
      session.hardwareInfo = hardwareInfo;

      if (hasHardwareTap) {
        console.log(
          `[HARDWARE_DETECTED] session=${session.sessionId} aaguid=${hardwareInfo.aaguid} nonZero=${hardwareInfo.aaguidNonZero} fmt=${hardwareInfo.fmt} transports=${JSON.stringify(hardwareInfo.transports)} vendorCert=${hardwareInfo.hasVendorCert} challengeMatched=${clientChallengeMatched} (mock validation marked failed)`
        );
      } else {
        console.log(
          `[COMPLETE] action=${session.action} attempt=${session.attempt} session=${session.sessionId} status=${outcome} elapsedMs=${payload.elapsedMs ?? 'n/a'} error=${payload.errorName || 'none'}`
        );
      }

      sendJson(res, 200, {
        ok: false,
        hardwareTapDetected: hasHardwareTap,
        mockValidationPassed: false,
        clientChallengeMatched,
        sessionId: session.sessionId,
        action: session.action,
        attempt: session.attempt,
        outcome,
        serverTimedOut: expired,
        elapsedMs: payload.elapsedMs ?? null,
        hardwareInfo,
        errorName: payload.errorName || null,
        errorMessage: payload.errorMessage || null,
        completedAt: session.completedAt,
        message: hasHardwareTap
          ? `Hardware WebAuthn tap detected (AAGUID: ${hardwareInfo.aaguid || 'none'}, fmt: ${hardwareInfo.fmt}), logged as mock-failed.`
          : `Mock FIDO server recorded ${outcome} (${payload.errorName || 'no card read'}).`,
      });
    } catch (err) {
      sendJson(res, 400, { ok: false, outcome: 'bad_request', message: err.message });
    }
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

server.listen(PORT, () => {
  console.log(`Mock FIDO server listening on http://localhost:${PORT}`);
});
