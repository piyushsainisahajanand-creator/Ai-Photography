# Apple App Attest

App Attest proves a request comes from a genuine, unmodified copy of **your** app on a real Apple device. It is **not** user authentication: there is no login, signup, session or user identity anywhere in this implementation.

## What is protected

| Path | Protection |
|---|---|
| `/api/*` (categories, images) | assertion required |
| `/hair/api/*` (categories, images, videos, `hairstyle`, `check-free-limit`, `ai-photography`, `portrait-animation`, `smart-skin`) | assertion required |
| `POST /attest/challenge`, `POST /attest/register` | **new**, public, rate limited (registration endpoints) |
| `/templates/*`, `/Images/*`, `/hair/images/*`, other `/hair/*` static files (images, videos), `GET /hair/`, `GET /health` | **public, unchanged. Media URLs stay reachable without App Attest** (CDN/`<img>`/AVPlayer can't sign requests) |

Successful responses are byte-for-byte what the existing controllers return; the middleware only runs before them. Only unverified requests get a new `401/400/429/503` error.

## Request contract

Registration (once per install, key stored in Keychain by iOS):
1. `POST /attest/challenge` -> `201 {challengeId, challenge(base64, 32 bytes), expiresAt}` (single use, expires in `APP_ATTEST_CHALLENGE_TTL_SECONDS`).
2. App: `generateKey()` -> `keyId`; `attestKey(keyId, clientDataHash: SHA256(challenge bytes))`.
3. `POST /attest/register {challengeId, keyId, attestation(base64)}` -> `201 {registered:true, keyId}`.

Every protected request carries three headers:

| Header | Value |
|---|---|
| `X-App-Attest-Key-Id` | the keyId (base64) |
| `X-App-Attest-Assertion` | base64 assertion from `generateAssertion` |
| `X-App-Attest-Timestamp` | Unix time in **milliseconds** (must be within `APP_ATTEST_CLOCK_SKEW_SECONDS`) |

Assertion `clientDataHash = SHA256(utf8(clientData))` with

```
clientData = "AA1\n" + METHOD + "\n" + pathAndQuery + "\n" + timestampMs + "\n" + bodyDigest
```
- `pathAndQuery` = the request path exactly as sent, including the query, e.g. `/hair/api/images?category=beard` (percent-encoded form).
- `bodyDigest` = lowercase hex SHA-256 of the raw body for JSON / urlencoded requests; SHA-256 of the empty string for no body (GET); `multipart:<Content-Length>` for multipart uploads (the stream is not buffered before multer, so the file bytes are covered by TLS, not by the signature).

Rejections (`Cache-Control: no-store`): `ATTEST_REQUIRED` 401, `ATTEST_MALFORMED` 400, `ATTEST_STALE` 401, `ATTEST_UNKNOWN_KEY` 401 (re-register), `ATTEST_INVALID` 401, `ATTEST_REPLAY` 401 (counter not higher than stored; retry with a new assertion), `RATE_LIMITED` 429, `ATTEST_NOT_CONFIGURED` 503. Main API shape: `{error:{code,message}}`; `/hair/api` shape: `{success:false,message,code}`. Details only go to server logs.

## What is verified at registration
CBOR `apple-appattest`; certificate chain leaf -> intermediate -> **Apple App Attestation Root CA** (bundled `src/appAttest/apple-app-attest-root-ca.pem`, public, SHA-256 `1CB9823B...C932`) with signatures, issuer and validity dates; nonce = `SHA256(authData || SHA256(challenge))` equals the leaf certificate extension `1.2.840.113635.100.8.2`; `keyId` = SHA-256 of the leaf public key; `rpIdHash` = `SHA256(TeamID.BundleID)`; counter = 0; AAGUID matches `APP_ATTEST_ENVIRONMENT`; credentialId = keyId. No `.p8` key is needed. The Apple receipt is stored but not sent to Apple (only needed for the optional fraud-metric API).

## Assertions
Signature over `SHA256(authenticatorData || clientDataHash)` using the stored public key, `rpIdHash`, and a counter strictly greater than the stored one, advanced with an atomic `findOneAndUpdate` (two requests can never consume the same counter).

## MongoDB (default connection, created at startup)
- `attestchallenges`: unique `challengeId`, TTL index on `expiresAt`.
- `attestdevices`: unique `keyId` (`counter`, `publicKey`, `environment`, `revoked`, `lastSeenAt`). Revoke a device with `db.attestdevices.updateOne({keyId:"..."},{$set:{revoked:true}})`.

## `.env`
```
APP_ATTEST_TEAM_ID=ABCDE12345            # Apple Developer Team ID (10 chars)
APP_ATTEST_BUNDLE_ID=com.yourcompany.app # iOS bundle identifier
APP_ATTEST_ENVIRONMENT=production        # production (App Store/TestFlight) | development (Xcode builds)
APP_ATTEST_MODE=enforce                  # enforce | monitor (log only; temporary rollout aid)
APP_ATTEST_CHALLENGE_TTL_SECONDS=300
APP_ATTEST_CLOCK_SKEW_SECONDS=300
# APP_ATTEST_ROOT_CA_PATH=               # optional override of the bundled Apple root
```
In `enforce` mode the server **refuses to start** if Team ID / Bundle ID are missing, and requests fail closed with 503 if config disappears at runtime. One backend serves one environment; use separate deployments (or switch the variable) for Xcode-debug builds.

## Install & deploy
```
cd backend
npm install --legacy-peer-deps   # (existing ioredis / ioredis-mock peer conflict; unrelated to this change)
npm test
```
1. Deploy with `APP_ATTEST_MODE=monitor` (nothing is blocked; failures are logged as `MONITOR (allowed)`).
2. Release the iOS build that registers and signs requests. Add the **App Attest capability** (entitlement `com.apple.developer.devicecheck.appattest-environment`).
3. When logs show only old/unsupported clients, set `APP_ATTEST_MODE=enforce` and restart.
4. Behind a reverse proxy, make sure the path is not rewritten (the signed path is `req.originalUrl`), and that `X-App-Attest-*` headers are forwarded.
Rate-limit counters are per process (in-memory); with several instances put a shared limiter in front.

## Known limitations / compatibility notes
- Already-released app versions and any web client (e.g. `hair.champslevl.com`) cannot produce assertions and get 401 once enforced.
- Devices without App Attest support (`DCAppAttestService.isSupported == false`: simulators, some old devices) are rejected by design; there is no bypass.
- Concurrent requests can reach the server out of order; the one with the lower counter gets `ATTEST_REPLAY`. The Swift client below serializes assertion generation and retries once with a new assertion.
- Reuse of a captured request is stopped by the counter; a delayed first delivery is limited by the timestamp window.

## Swift client

```swift
import Foundation
import DeviceCheck
import CryptoKit

actor AppAttestClient {
    static let shared = AppAttestClient()
    private let baseURL = URL(string: "https://api.example.com")!   // your host
    private let keyIdDefaultsKey = "appattest.keyId"                 // keyId is not secret; the private key lives in the Secure Enclave
    private let service = DCAppAttestService.shared

    enum AttestError: Error { case unsupported, server(Int) }

    // MARK: Registration (call once at launch before the first API request)
    func ensureRegistered() async throws -> String {
        guard service.isSupported else { throw AttestError.unsupported }   // do NOT fall back to unsigned requests
        if let id = UserDefaults.standard.string(forKey: keyIdDefaultsKey) { return id }

        struct Challenge: Decodable { let challengeId: String; let challenge: String }
        var req = URLRequest(url: baseURL.appendingPathComponent("attest/challenge")); req.httpMethod = "POST"
        let (cd, cr) = try await URLSession.shared.data(for: req)
        guard (cr as? HTTPURLResponse)?.statusCode == 201 else { throw AttestError.server(0) }
        let ch = try JSONDecoder().decode(Challenge.self, from: cd)

        let keyId = try await service.generateKey()
        let hash = Data(SHA256.hash(data: Data(base64Encoded: ch.challenge)!))
        let attestation = try await service.attestKey(keyId, clientDataHash: hash)

        var reg = URLRequest(url: baseURL.appendingPathComponent("attest/register")); reg.httpMethod = "POST"
        reg.setValue("application/json", forHTTPHeaderField: "Content-Type")
        reg.httpBody = try JSONEncoder().encode(["challengeId": ch.challengeId, "keyId": keyId,
                                                 "attestation": attestation.base64EncodedString()])
        let (_, rr) = try await URLSession.shared.data(for: reg)
        guard (rr as? HTTPURLResponse)?.statusCode == 201 else { throw AttestError.server((rr as? HTTPURLResponse)?.statusCode ?? 0) }
        UserDefaults.standard.set(keyId, forKey: keyIdDefaultsKey)
        return keyId
    }

    // MARK: Signed requests. Actor isolation serializes assertion generation so counters increase in order.
    func send(_ request: URLRequest, retry: Bool = true) async throws -> (Data, HTTPURLResponse) {
        let keyId = try await ensureRegistered()
        var signed = request
        let url = request.url!
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        let pathAndQuery = comps.percentEncodedPath + (comps.percentEncodedQuery.map { "?\($0)" } ?? "")
        let timestamp = String(Int64(Date().timeIntervalSince1970 * 1000))

        let bodyDigest: String
        if let body = request.httpBody, (request.value(forHTTPHeaderField: "Content-Type") ?? "").hasPrefix("multipart/form-data") {
            bodyDigest = "multipart:\(body.count)"      // must equal the Content-Length that is sent
        } else {
            bodyDigest = SHA256.hash(data: request.httpBody ?? Data()).map { String(format: "%02x", $0) }.joined()
        }
        let clientData = "AA1\n\(request.httpMethod ?? "GET")\n\(pathAndQuery)\n\(timestamp)\n\(bodyDigest)"
        let hash = Data(SHA256.hash(data: Data(clientData.utf8)))
        let assertion = try await service.generateAssertion(keyId, clientDataHash: hash)

        signed.setValue(keyId, forHTTPHeaderField: "X-App-Attest-Key-Id")
        signed.setValue(assertion.base64EncodedString(), forHTTPHeaderField: "X-App-Attest-Assertion")
        signed.setValue(timestamp, forHTTPHeaderField: "X-App-Attest-Timestamp")

        let (data, resp) = try await URLSession.shared.data(for: signed)
        let http = resp as! HTTPURLResponse
        if http.statusCode == 401, retry {
            let code = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]).flatMap {
                ($0["error"] as? [String: Any])?["code"] as? String ?? $0["code"] as? String }
            if code == "ATTEST_REPLAY" || code == "ATTEST_STALE" { return try await send(request, retry: false) }
            if code == "ATTEST_UNKNOWN_KEY" {                       // server lost the key: re-attest with a new key
                UserDefaults.standard.removeObject(forKey: keyIdDefaultsKey)
                return try await send(request, retry: false)
            }
        }
        return (data, http)
    }
}

// Usage: replace URLSession.shared.data(for:) on API calls with AppAttestClient.shared.send(_:)
// Image/video URLs (/templates, /Images, /hair/images, /hair/videos...) keep loading normally, unsigned.
//
// Multipart uploads: build the body Data yourself (so httpBody is set), set
// "Content-Type: multipart/form-data; boundary=..." and URLSession will send the same Content-Length.
```
