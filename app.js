const beginBtn = document.getElementById('beginBtn');
const flowModeEl = document.getElementById('flowMode');
const timerEl = document.getElementById('timer');
const statusEl = document.getElementById('status');
const logList = document.getElementById('logList');
const logsPanel = document.getElementById('logsPanel');
const toggleLogsBtn = document.getElementById('toggleLogsBtn');
const copyLogsBtn = document.getElementById('copyLogsBtn');

let copyResetTimer = null;

const MAX_ATTEMPTS = 2;
let currentAttempt = 0;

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
  timeSpan.textContent = `[${time}] `;

  const tagSpan = document.createElement('span');
  tagSpan.className = `log-tag tag-${level}`;
  tagSpan.textContent = `[${tag}] `;

  li.appendChild(timeSpan);
  li.appendChild(tagSpan);
  li.appendChild(document.createTextNode(message));
  logList.appendChild(li);
  logList.scrollTop = logList.scrollHeight;
}

beginBtn.addEventListener('click', async () => {
  if (!WebAuthnHelper.isSupported()) {
    const msg = 'WebAuthn is unavailable (requires HTTPS or localhost).';
    statusEl.textContent = msg;
    addLog('ERROR', msg, 'err');
    return;
  }

  // Clear logs only when starting a fresh 2-attempt session
  if (currentAttempt === 0) {
    logList.innerHTML = '';
  }

  currentAttempt += 1;
  const attempt = currentAttempt;
  const action = flowModeEl.value;

  beginBtn.disabled = true;
  flowModeEl.disabled = true;
  timerEl.classList.remove('warn');
  timerEl.textContent = '15.0s';
  statusEl.textContent = `Attempt ${attempt}/${MAX_ATTEMPTS}: Requesting ${action} challenge...`;
  addLog(
    'UI',
    `${attempt === 1 ? 'Begin' : 'Retry'} clicked (action=${action}, attempt=${attempt}/${MAX_ATTEMPTS}) -> POST /api/fido/begin`
  );

  let sessionId = null;
  let countdownInterval = null;
  let timeoutHandle = null;

  try {
    const beginRes = await fetch('/api/fido/begin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, attempt }),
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
      `action=${action} | attempt=${attempt}/${MAX_ATTEMPTS} | sessionId=${sessionId} | challenge=${opts.challenge}`,
      'ok'
    );

    const startTime = Date.now();
    const deadline = startTime + timeoutMs;
    let timedOut = false;

    const controller = new AbortController();
    timeoutHandle = setTimeout(() => {
      timedOut = true;
      addLog('TIMER', `Attempt ${attempt}: 15s timer expired -> closing NFC reader`, 'warn');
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

    statusEl.textContent = `Attempt ${attempt}/${MAX_ATTEMPTS}: Tap your NFC card now (15s)...`;
    addLog(
      'WEBAUTHN',
      action === 'register'
        ? "Calling WebAuthnHelper.createCredential() (attestation: 'direct', cross-platform)"
        : "Calling WebAuthnHelper.getAssertion() with transports: ['nfc']"
    );

    let completePayload;
    try {
      const credential =
        action === 'register'
          ? await WebAuthnHelper.createCredential(opts, { signal: controller.signal })
          : await WebAuthnHelper.getAssertion(opts, { signal: controller.signal });

      const elapsedMs = Date.now() - startTime;
      addLog('WEBAUTHN', `Card responded in ${elapsedMs}ms (id=${credential.id})`, 'ok');

      if (credential.response && credential.response.attestationObject) {
        try {
          const parsed = WebAuthnHelper.parseAttestationObject(
            credential.response.attestationObject
          );
          const transports = credential.response.transports || [];
          addLog(
            'HARDWARE',
            `WebAuthn NFC ceremony performed! AAGUID=${parsed.aaguid} (nonZero=${parsed.aaguidNonZero}) | fmt=${parsed.fmt} | transports=${JSON.stringify(transports)} | vendorCert=${parsed.hasVendorCert} | UP=${parsed.flags.userPresent} AT=${parsed.flags.attestedCredentialData}`,
            'ok'
          );
        } catch (parseErr) {
          addLog('HARDWARE', `Could not parse attestationObject: ${parseErr.message}`, 'warn');
        }
      }

      completePayload = {
        sessionId,
        status: 'hardware_response',
        elapsedMs,
        credentialId: credential.id,
        rawId: credential.rawId,
        response: credential.response,
      };
    } catch (err) {
      const elapsedMs = Date.now() - startTime;
      const isTimeout = timedOut || err.name === 'AbortError';
      const outcomeStatus = isTimeout ? 'timeout' : 'error';

      addLog(
        isTimeout ? 'TIMEOUT' : 'WEBAUTHN_ERR',
        `Attempt ${attempt}: ${err.name}: ${err.message} (elapsed ${elapsedMs}ms)`,
        isTimeout ? 'warn' : 'err'
      );

      completePayload = {
        sessionId,
        status: outcomeStatus,
        elapsedMs,
        errorName: isTimeout ? 'TimeoutError' : err.name,
        errorMessage: isTimeout
          ? `Customer did not complete NFC tap within 15 seconds (attempt ${attempt}/${MAX_ATTEMPTS}).`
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
      completeData.hardwareTapDetected ? 'ok' : 'warn'
    );

    if (completeData.hardwareTapDetected) {
      currentAttempt = 0;
      beginBtn.textContent = 'Begin';
      statusEl.textContent = completeData.message;
      addLog(
        'FLOW',
        'Real WebAuthn card interaction logged (mock validation marked failed as expected).',
        'warn'
      );
    } else if (attempt < MAX_ATTEMPTS) {
      beginBtn.textContent = 'Retry';
      statusEl.textContent = `Attempt ${attempt}/${MAX_ATTEMPTS} ${completeData.outcome}. Tap Retry for a second chance.`;
      addLog('FLOW', 'First attempt ended -> button updated to Retry (1 chance remaining)', 'warn');
    } else {
      currentAttempt = 0;
      beginBtn.textContent = 'Begin';
      statusEl.textContent = 'All 2 attempts timed out/failed. Tap Begin to start a new session.';
      addLog('FLOW', 'All 2 attempts used -> reset button back to Begin', 'err');
    }
  } catch (err) {
    clearTimeout(timeoutHandle);
    clearInterval(countdownInterval);
    addLog('ERROR', err.message, 'err');

    if (attempt < MAX_ATTEMPTS) {
      beginBtn.textContent = 'Retry';
      statusEl.textContent = `Attempt ${attempt}/${MAX_ATTEMPTS} failed (${err.message}). Tap Retry to try again.`;
    } else {
      currentAttempt = 0;
      beginBtn.textContent = 'Begin';
      statusEl.textContent = `Flow error on final attempt: ${err.message}. Tap Begin to restart.`;
    }
  } finally {
    beginBtn.disabled = false;
    flowModeEl.disabled = false;
  }
});

function setCopyLabel(label) {
  copyLogsBtn.textContent = label;
  clearTimeout(copyResetTimer);
  copyResetTimer = setTimeout(() => {
    copyLogsBtn.textContent = 'Copy';
  }, 1500);
}

toggleLogsBtn.addEventListener('click', () => {
  const expanded = logList.hidden;
  logList.hidden = !expanded;
  logsPanel.classList.toggle('expanded', expanded);
  toggleLogsBtn.setAttribute('aria-expanded', String(expanded));
  toggleLogsBtn.textContent = expanded ? '▴ Hide' : '▾ Show';
  if (expanded) {
    logList.scrollTop = logList.scrollHeight;
  }
});

copyLogsBtn.addEventListener('click', async () => {
  const text = Array.from(logList.querySelectorAll('li'), (li) => li.textContent).join('\n');
  if (!text) {
    setCopyLabel('Empty');
    return;
  }

  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      throw new Error('Clipboard API unavailable');
    }
    setCopyLabel('Copied!');
  } catch (_) {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    setCopyLabel(ok ? 'Copied!' : 'Failed');
  }
});
