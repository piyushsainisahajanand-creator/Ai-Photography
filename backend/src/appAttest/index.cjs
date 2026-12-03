const crypto = require('node:crypto');
const express = require('express');
const rateLimit = require('express-rate-limit');
const { z } = require('zod');
const { getConfig, configProblems } = require('./config.cjs');
const { AttestChallenge, AttestDevice, ensureIndexes } = require('./models.cjs');
const { verifyAttestation, verifyAssertion, sha256 } = require('./verify.cjs');

// App Attest = app/device integrity only. It does not identify users; there is no login or session here.
// Request signature contract (the iOS app signs exactly this string, see docs/APP_ATTEST.md):
//   clientData = "AA1\n" + METHOD + "\n" + originalUrl(path+query) + "\n" + timestampMs + "\n" + bodyDigest
//   assertion clientDataHash = SHA256(clientData)
//   bodyDigest = hex SHA-256 of the raw body for JSON / urlencoded bodies (empty body = SHA-256 of ""),
//                "multipart:<Content-Length>" for multipart uploads (the stream is not buffered before multer).

const EMPTY_SHA256 = crypto.createHash('sha256').update('').digest('hex');
const B64_KEY_ID = /^[A-Za-z0-9+/]{43}=$/; // base64 of 32 bytes
const B64 = /^[A-Za-z0-9+/]+=*$/;

/** body-parser `verify` hook: records the SHA-256 of the raw JSON / urlencoded body for assertion binding. */
function captureBodyHash(req, res, buf) {
  req.rawBodySha256 = crypto.createHash('sha256').update(buf).digest('hex');
}

function bodyDigest(req) {
  if (req.rawBodySha256) return req.rawBodySha256;
  const len = req.headers['content-length'];
  const chunked = !!req.headers['transfer-encoding'];
  if (!chunked && (!len || len === '0')) return EMPTY_SHA256;
  if (/^multipart\/form-data/i.test(req.headers['content-type'] || '')) return `multipart:${chunked ? 'chunked' : len}`;
  return 'unhashed';
}

class Reject extends Error {
  constructor(status, code, message, detail) {
    super(detail || message);
    this.status = status;
    this.code = code;
    this.publicMessage = message;
  }
}

const reply = (res, format, status, code, message) => {
  res.set('Cache-Control', 'no-store');
  if (format === 'hair') return res.status(status).json({ success: false, message, code });
  return res.status(status).json({ error: { code, message } });
};

const limiterMessage = { error: { code: 'RATE_LIMITED', message: 'Too many requests. Please try again later.' } };
const makeLimiter = (windowMs, limit, extra = {}) =>
  rateLimit({ windowMs, limit, standardHeaders: true, legacyHeaders: false, message: limiterMessage, ...extra });

/**
 * Middleware: verifies the App Attest assertion on a request before the existing controllers run.
 * format: 'main' ({error:{code,message}}) or 'hair' ({success:false,message,code}).
 */
function protect({ format = 'main' } = {}) {
  // Counts only requests that failed verification, so repeated bad assertions from one IP get throttled.
  const failures = makeLimiter(10 * 60 * 1000, 40, {
    skipSuccessfulRequests: true,
    requestWasSuccessful: (req, res) => res.locals.attestOk === true,
  });

  const verify = async (req, res, next) => {
    const cfg = getConfig();
    // APP_ATTEST_ENABLED=false: App Attest is switched off, every request passes through unchecked.
    if (!cfg.enabled) {
      res.locals.attestOk = true;
      return next();
    }
    try {
      // Fail closed: never run without a valid configuration (monitor mode is the only explicit pass-through).
      if (configProblems(cfg).length) throw new Reject(503, 'ATTEST_NOT_CONFIGURED', 'Service temporarily unavailable', 'App Attest is not configured');

      const keyId = req.get('x-app-attest-key-id');
      const assertionB64 = req.get('x-app-attest-assertion');
      const tsRaw = req.get('x-app-attest-timestamp');
      if (!keyId || !assertionB64 || !tsRaw) throw new Reject(401, 'ATTEST_REQUIRED', 'App Attest assertion required');
      if (!B64_KEY_ID.test(keyId) || assertionB64.length > 4096 || !B64.test(assertionB64) || !/^\d{10,16}$/.test(tsRaw)) {
        throw new Reject(400, 'ATTEST_MALFORMED', 'Malformed App Attest headers');
      }
      const ts = Number(tsRaw);
      if (Math.abs(Date.now() - ts) > cfg.clockSkewSeconds * 1000) {
        throw new Reject(401, 'ATTEST_STALE', 'Request timestamp out of range');
      }

      const device = await AttestDevice.findOne({ keyId, revoked: { $ne: true } }).lean();
      if (!device) throw new Reject(401, 'ATTEST_UNKNOWN_KEY', 'Device is not registered');

      const clientData = `AA1\n${req.method}\n${req.originalUrl}\n${ts}\n${bodyDigest(req)}`;
      let result;
      try {
        result = verifyAssertion({
          assertion: Buffer.from(assertionB64, 'base64'),
          publicKey: device.publicKey,
          clientDataHash: sha256(Buffer.from(clientData, 'utf8')),
          storedCounter: device.counter,
        });
      } catch (e) {
        throw new Reject(401, 'ATTEST_INVALID', 'Invalid App Attest assertion', e.message);
      }
      if (result.replay) throw new Reject(401, 'ATTEST_REPLAY', 'Assertion already used', `counter ${result.counter} <= ${device.counter}`);

      // Atomic: only advances if no concurrent request already consumed this (or a higher) counter.
      const updated = await AttestDevice.findOneAndUpdate(
        { keyId, counter: { $lt: result.counter } },
        { $set: { counter: result.counter, lastSeenAt: new Date() } }
      );
      if (!updated) throw new Reject(401, 'ATTEST_REPLAY', 'Assertion already used', 'counter race');

      res.locals.attestOk = true;
      req.attestKeyId = keyId;
      return next();
    } catch (err) {
      const rej = err instanceof Reject ? err : new Reject(503, 'ATTEST_UNAVAILABLE', 'Service temporarily unavailable', err.message);
      console.warn(`[app-attest] ${cfg.mode === 'monitor' ? 'MONITOR (allowed)' : 'rejected'} ${req.method} ${req.originalUrl}: ${rej.code} - ${rej.message}`);
      if (cfg.mode === 'monitor') {
        res.locals.attestOk = true; // do not throttle while only monitoring
        return next();
      }
      return reply(res, format, rej.status, rej.code, rej.publicMessage);
    }
  };

  return [failures, verify];
}

// ---- registration endpoints: POST /attest/challenge, POST /attest/register ----
const registerBody = z.object({
  challengeId: z.string().regex(/^[0-9a-f]{32}$/),
  keyId: z.string().regex(B64_KEY_ID),
  attestation: z.string().max(40000).regex(B64),
});

function createRouter() {
  const router = express.Router();
  router.use(express.json({ limit: '64kb' }));
  const send = (res, status, code, message) => reply(res, 'main', status, code, message);

  // When App Attest is disabled there is nothing to register against.
  router.use((req, res, next) => (getConfig().enabled ? next() : send(res, 404, 'ATTEST_DISABLED', 'App Attest is disabled')));

  router.post('/challenge', makeLimiter(60 * 1000, 20), async (req, res) => {
    try {
      const cfg = getConfig();
      if (configProblems(cfg).length) return send(res, 503, 'ATTEST_NOT_CONFIGURED', 'Service temporarily unavailable');
      const challengeId = crypto.randomBytes(16).toString('hex');
      const challenge = crypto.randomBytes(32).toString('base64');
      const expiresAt = new Date(Date.now() + cfg.challengeTtlSeconds * 1000);
      await AttestChallenge.create({ challengeId, challenge, expiresAt });
      res.set('Cache-Control', 'no-store');
      return res.status(201).json({ challengeId, challenge, expiresAt: expiresAt.toISOString() });
    } catch (e) {
      console.error('[app-attest] challenge failed:', e.message);
      return send(res, 500, 'INTERNAL_ERROR', 'Internal server error');
    }
  });

  router.post('/register', makeLimiter(15 * 60 * 1000, 15), async (req, res) => {
    try {
      const cfg = getConfig();
      if (configProblems(cfg).length) return send(res, 503, 'ATTEST_NOT_CONFIGURED', 'Service temporarily unavailable');
      const parsed = registerBody.safeParse(req.body);
      if (!parsed.success) return send(res, 400, 'INVALID_REQUEST', 'Invalid request body');
      const { challengeId, keyId, attestation } = parsed.data;

      // Consume the challenge first (single-use, even when verification below fails) and only if not expired.
      const ch = await AttestChallenge.findOneAndUpdate(
        { challengeId, used: false, expiresAt: { $gt: new Date() } },
        { $set: { used: true } }
      ).lean();
      if (!ch) return send(res, 400, 'CHALLENGE_INVALID', 'Challenge is invalid, expired or already used');

      let v;
      try {
        v = verifyAttestation({ attestation: Buffer.from(attestation, 'base64'), keyId, challenge: Buffer.from(ch.challenge, 'base64') });
      } catch (e) {
        console.warn(`[app-attest] attestation rejected: ${e.message}`);
        return send(res, 400, 'ATTESTATION_INVALID', 'Attestation could not be verified');
      }

      try {
        await AttestDevice.create({ keyId, publicKey: v.publicKey, counter: 0, environment: v.environment, receipt: v.receipt, lastSeenAt: new Date() });
      } catch (e) {
        if (e.code === 11000) return send(res, 409, 'KEY_ALREADY_REGISTERED', 'Key is already registered');
        throw e;
      }
      res.set('Cache-Control', 'no-store');
      return res.status(201).json({ registered: true, keyId });
    } catch (e) {
      console.error('[app-attest] register failed:', e.message);
      return send(res, 500, 'INTERNAL_ERROR', 'Internal server error');
    }
  });

  // Malformed JSON etc. -> generic 400, no stack traces.
  // eslint-disable-next-line no-unused-vars
  router.use((err, req, res, next) => send(res, err.status === 413 ? 413 : 400, 'INVALID_REQUEST', 'Invalid request'));
  return router;
}

/** Call once at startup: validates config (enforce mode refuses to start misconfigured) and builds indexes. */
async function init() {
  const cfg = getConfig();
  if (!cfg.enabled) {
    console.warn('[app-attest] DISABLED (APP_ATTEST_ENABLED=false): requests are NOT verified. Do not use in production.');
    return;
  }
  const problems = configProblems(cfg);
  if (problems.length && cfg.mode === 'enforce') {
    throw new Error(`App Attest misconfigured: ${problems.join('; ')}`);
  }
  if (problems.length) console.warn(`[app-attest] misconfigured (monitor mode): ${problems.join('; ')}`);
  if (cfg.mode === 'monitor') console.warn('[app-attest] MONITOR mode: unverified requests are only logged, NOT blocked. Switch to APP_ATTEST_MODE=enforce.');
  await ensureIndexes();
}

module.exports = { protect, createRouter, captureBodyHash, init };
