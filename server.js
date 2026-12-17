const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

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
    const sessionId = crypto.randomUUID();
    const challenge = toBase64Url(crypto.randomBytes(32));
    const mockCredentialId = toBase64Url(crypto.randomBytes(32));
    const hostHeader = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost').split(',')[0].trim();
    const rpId = hostHeader.split(':')[0];

    const sessionRecord = {
      sessionId,
      attempt,
      challenge,
      rpId,
      createdAt: new Date().toISOString(),
      expiresAt: Date.now() + TIMEOUT_MS,
      status: 'pending',
    };
    sessions.set(sessionId, sessionRecord);

    console.log(`[BEGIN] attempt=${attempt} session=${sessionId} rpId=${rpId} challenge=${challenge}`);

    sendJson(res, 200, {
      sessionId,
      attempt,
      timeoutMs: TIMEOUT_MS,
      publicKeyOptions: {
        challenge,
        rpId,
        timeout: TIMEOUT_MS,
        userVerification: 'discouraged',
        hints: ['security-key'],
        allowCredentials: [
          {
            type: 'public-key',
            id: mockCredentialId,
            transports: ['nfc'],
          },
        ],
      },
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
      session.status = payload.status || (expired ? 'timeout' : 'failed');
      session.completedAt = new Date().toISOString();
      session.clientOutcome = payload;

      console.log(
        `[COMPLETE] attempt=${session.attempt} session=${session.sessionId} status=${session.status} elapsedMs=${payload.elapsedMs ?? 'n/a'} error=${payload.errorName || 'none'}`
      );

      sendJson(res, 200, {
        ok: session.status === 'success',
        sessionId: session.sessionId,
        attempt: session.attempt,
        outcome: session.status,
        serverTimedOut: expired,
        elapsedMs: payload.elapsedMs ?? null,
        errorName: payload.errorName || null,
        errorMessage: payload.errorMessage || null,
        credentialId: payload.credentialId || null,
        completedAt: session.completedAt,
        message:
          session.status === 'success'
            ? 'Mock FIDO server received credential assertion.'
            : `Mock FIDO server recorded ${session.status} (${payload.errorName || 'no card read'}).`,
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
