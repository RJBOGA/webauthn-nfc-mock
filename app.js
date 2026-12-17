const beginBtn = document.getElementById('beginBtn');
const timerEl = document.getElementById('timer');
const statusEl = document.getElementById('status');
const logList = document.getElementById('logList');

function addLog(tag, message, level = 'info') {
  const li = document.createElement('li');
  const time = new Date().toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });

  const timeSpan = document.createElement('span');
  timeSpan.className = 'log-time';
  timeSpan.textContent = `[${time}]`;

  const tagSpan = document.createElement('span');
  tagSpan.className = `log-tag tag-${level}`;
  tagSpan.textContent = `[${tag}]`;

  li.appendChild(timeSpan);
  li.appendChild(tagSpan);
  li.appendChild(document.createTextNode(message));
  logList.appendChild(li);
  logList.scrollTop = logList.scrollHeight;
}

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

function toBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

beginBtn.addEventListener('click', async () => {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    const msg = 'WebAuthn is unavailable (requires HTTPS or localhost).';
    statusEl.textContent = msg;
    addLog('ERROR', msg, 'err');
    return;
  }

  beginBtn.disabled = true;
  logList.innerHTML = '';
  timerEl.classList.remove('warn');
  timerEl.textContent = '15.0s';
  statusEl.textContent = 'Requesting challenge from mock backend...';
  addLog('UI', 'Begin clicked -> sending POST /api/fido/begin');

  let sessionId = null;
  let countdownInterval = null;
  let timeoutHandle = null;

  try {
    const beginRes = await fetch('/api/fido/begin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'authenticate' }),
    });

    if (!beginRes.ok) {
      throw new Error(`Begin API failed with HTTP ${beginRes.status}`);
    }

    const beginData = await beginRes.json();
    sessionId = beginData.sessionId;
    const timeoutMs = beginData.timeoutMs || 15000;
    const opts = beginData.publicKeyOptions;

    addLog(
      'BEGIN',
      `sessionId=${sessionId} | rpId=${opts.rpId} | challenge=${opts.challenge}`,
      'ok'
    );

    const startTime = Date.now();
    const deadline = startTime + timeoutMs;
    let timedOut = false;

    const controller = new AbortController();
    timeoutHandle = setTimeout(() => {
      timedOut = true;
      addLog('TIMER', '15s timer expired -> aborting WebAuthn request', 'warn');
      controller.abort();
    }, timeoutMs);

    countdownInterval = setInterval(() => {
      const remainingMs = Math.max(0, deadline - Date.now());
      const remainingSec = (remainingMs / 1000).toFixed(1);
      timerEl.textContent = `${remainingSec}s`;
      if (remainingMs <= 5000) {
        timerEl.classList.add('warn');
      }
      if (remainingMs === 0) {
        clearInterval(countdownInterval);
      }
    }, 100);

    statusEl.textContent = 'Tap your NFC card now (waiting up to 15 seconds)...';
    addLog('WEBAUTHN', "Calling navigator.credentials.get() with transports: ['nfc']");

    let completePayload;
    try {
      const credential = await navigator.credentials.get({
        signal: controller.signal,
        publicKey: {
          challenge: fromBase64Url(opts.challenge),
          rpId: opts.rpId,
          timeout: timeoutMs,
          userVerification: opts.userVerification || 'discouraged',
          hints: opts.hints || ['security-key'],
          allowCredentials: (opts.allowCredentials || []).map((cred) => ({
            type: cred.type,
            id: fromBase64Url(cred.id),
            transports: cred.transports,
          })),
        },
      });

      const elapsedMs = Date.now() - startTime;
      addLog('WEBAUTHN', `Credential returned in ${elapsedMs}ms (id=${credential.id})`, 'ok');

      completePayload = {
        sessionId,
        status: 'success',
        elapsedMs,
        credentialId: credential.id,
        rawId: toBase64Url(credential.rawId),
        response: {
          clientDataJSON: toBase64Url(credential.response.clientDataJSON),
          authenticatorData: toBase64Url(credential.response.authenticatorData),
          signature: toBase64Url(credential.response.signature),
        },
      };
    } catch (err) {
      const elapsedMs = Date.now() - startTime;
      const isTimeout = timedOut || err.name === 'AbortError';
      const outcomeStatus = isTimeout ? 'timeout' : 'error';

      addLog(
        isTimeout ? 'TIMEOUT' : 'WEBAUTHN_ERR',
        `${err.name}: ${err.message} (elapsed ${elapsedMs}ms)`,
        isTimeout ? 'warn' : 'err'
      );

      completePayload = {
        sessionId,
        status: outcomeStatus,
        elapsedMs,
        errorName: isTimeout ? 'TimeoutError' : err.name,
        errorMessage: isTimeout
          ? 'Customer did not complete NFC tap within 15 seconds.'
          : err.message,
      };
    } finally {
      clearTimeout(timeoutHandle);
      clearInterval(countdownInterval);
    }

    statusEl.textContent = `Sending ${completePayload.status} result to mock backend...`;
    addLog('COMPLETE', `Sending POST /api/fido/complete (${completePayload.status})`);

    const completeRes = await fetch('/api/fido/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(completePayload),
    });
    const completeData = await completeRes.json();

    addLog(
      'BACKEND',
      `Response (${completeRes.status}): ${JSON.stringify(completeData)}`,
      completeData.ok ? 'ok' : 'warn'
    );
    statusEl.textContent = completeData.message || `Finished with outcome: ${completeData.outcome}`;
  } catch (err) {
    clearTimeout(timeoutHandle);
    clearInterval(countdownInterval);
    statusEl.textContent = `Flow error: ${err.message}`;
    addLog('ERROR', err.message, 'err');
  } finally {
    beginBtn.disabled = false;
  }
});
