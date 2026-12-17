const beginBtn = document.getElementById('beginBtn');
const timerEl = document.getElementById('timer');
const statusEl = document.getElementById('status');
const logList = document.getElementById('logList');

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

  beginBtn.disabled = true;
  timerEl.classList.remove('warn');
  timerEl.textContent = '15.0s';
  statusEl.textContent = `Attempt ${attempt}/${MAX_ATTEMPTS}: Requesting challenge from mock backend...`;
  addLog(
    'UI',
    `${attempt === 1 ? 'Begin' : 'Retry'} clicked (Attempt ${attempt}/${MAX_ATTEMPTS}) -> sending POST /api/fido/begin`
  );

  let sessionId = null;
  let countdownInterval = null;
  let timeoutHandle = null;

  try {
    const beginRes = await fetch('/api/fido/begin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'authenticate', attempt }),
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
      `attempt=${attempt}/${MAX_ATTEMPTS} | sessionId=${sessionId} | rpId=${opts.rpId} | challenge=${opts.challenge}`,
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
    addLog('WEBAUTHN', "Calling WebAuthnHelper.getAssertion() with transports: ['nfc']");

    let completePayload;
    try {
      const assertion = await WebAuthnHelper.getAssertion(opts, {
        signal: controller.signal,
      });

      const elapsedMs = Date.now() - startTime;
      addLog('WEBAUTHN', `Credential returned in ${elapsedMs}ms (id=${assertion.id})`, 'ok');

      completePayload = {
        sessionId,
        status: 'success',
        elapsedMs,
        credentialId: assertion.id,
        rawId: assertion.rawId,
        response: assertion.response,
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
      completeData.ok ? 'ok' : 'warn'
    );

    if (completeData.ok) {
      currentAttempt = 0;
      beginBtn.textContent = 'Begin';
      statusEl.textContent = completeData.message;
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
  }
});
