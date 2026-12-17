# WebAuthn NFC Mock Flow

Static frontend (`index.html` + `webauthn.js` + `app.js`) paired with a zero-dependency Node.js mock FIDO server (`server.js`) to test mobile WebAuthn NFC prompts (`transports: ['nfc']`), a 15-second countdown timeout, and `/begin` → `/complete` logging.

## Files

- `webauthn.js` — Reusable WebAuthn helper (`WebAuthnHelper` for `getAssertion`, `createCredential`, `parseAttestationObject` CBOR/AAGUID extraction, base64url encoding/decoding, and option preparation) with no DOM or backend coupling.
- `app.js` — UI actions, 15s countdown timer, 2-attempt **Begin** → **Retry** logic, live flow & hardware AAGUID logging, and `/api/fido/begin` → `/api/fido/complete` orchestration.
- `index.html` — Minimal page markup, mode selector (`register` vs `authenticate`), and styling.
- `server.js` — Mock FIDO HTTP server that extracts and logs hardware `AAGUID` / `fmt` / `transports` / vendor-cert presence on `/api/fido/complete` even when marking mock validation as failed.

## Run Locally

```bash
node server.js
```

Open `http://localhost:8080` on your PC, or expose port `8080` over HTTPS (e.g. `ngrok http 8080`) to test on a mobile browser.

## Endpoints

- `GET /` — Serves `index.html` with a single **Begin** button, 15.0s countdown timer, and live flow log panel.
- `POST /api/fido/begin` — Generates a random 32-byte base64url `challenge`, `sessionId`, `rpId`, `timeout: 15000`, and `allowCredentials` (`transports: ['nfc']`).
- `POST /api/fido/complete` — Records the WebAuthn result (`success`, `timeout`, or `error`) and returns a JSON summary.
