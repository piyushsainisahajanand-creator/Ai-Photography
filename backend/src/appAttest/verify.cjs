const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { decode } = require('cbor-x');
const { getConfig } = require('./config.cjs');

const sha256 = (...parts) => {
  const h = crypto.createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
const equal = (a, b) => a.length === b.length && crypto.timingSafeEqual(a, b);
const toBuf = (v) => {
  if (!Buffer.isBuffer(v) && !(v instanceof Uint8Array)) throw new Error('expected byte string');
  return Buffer.from(v);
};

class AttestError extends Error {}
const must = (cond, msg) => {
  if (!cond) throw new AttestError(msg);
};

// ---- minimal DER reader (only used to read the nonce extension of the leaf certificate) ----
function tlv(buf, off) {
  const tag = buf[off];
  let len = buf[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    must(n >= 1 && n <= 3, 'bad DER length');
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[off + 2 + i];
    hdr = 2 + n;
  }
  must(off + hdr + len <= buf.length, 'truncated DER');
  return { tag, start: off + hdr, end: off + hdr + len };
}
const children = (buf, node) => {
  const out = [];
  for (let o = node.start; o < node.end; ) {
    const c = tlv(buf, o);
    out.push(c);
    o = c.end;
  }
  return out;
};

// OID 1.2.840.113635.100.8.2
const NONCE_OID = Buffer.from('2a864886f763640802', 'hex');
function certNonce(der) {
  const cert = tlv(der, 0);
  const tbs = children(der, cert)[0];
  const ext = children(der, tbs).find((n) => n.tag === 0xa3);
  must(ext, 'certificate has no extensions');
  for (const e of children(der, children(der, ext)[0])) {
    const [oid, ...rest] = children(der, e);
    if (oid.tag === 0x06 && equal(der.subarray(oid.start, oid.end), NONCE_OID)) {
      const octet = rest[rest.length - 1]; // value OCTET STRING (a BOOLEAN "critical" may precede it)
      const seq = tlv(der, octet.start);
      const ctx = tlv(der, seq.start); // [1]
      const inner = tlv(der, ctx.start); // OCTET STRING nonce
      must(inner.tag === 0x04, 'bad nonce extension');
      return der.subarray(inner.start, inner.end);
    }
  }
  throw new AttestError('nonce extension not found');
}

let rootCache;
function appleRoot() {
  const p = getConfig().rootCaPath || path.join(__dirname, 'apple-app-attest-root-ca.pem');
  if (!rootCache || rootCache.p !== p) rootCache = { p, cert: new crypto.X509Certificate(fs.readFileSync(p)) };
  return rootCache.cert;
}

// authData = rpIdHash(32) | flags(1) | counter(4) | [attested credential data: aaguid(16) | credId length(2) | credId | ...]
// Only an attestation carries the credential data. An assertion's authData is just the first 37 bytes, but real devices
// (iOS 26) append a CBOR extension map to it (e.g. "apple_bundle_version_01", "apple_validation_category_01") and also
// set the AT flag, so for assertions the bytes after the header must not be read as credential data (credential: false).
function parseAuthData(ad, { credential = true } = {}) {
  must(ad.length >= 37, 'authData too short');
  const out = { rpIdHash: ad.subarray(0, 32), counter: ad.readUInt32BE(33) };
  if (credential && ad.length > 37) {
    must(ad.length >= 55, 'authData too short');
    out.aaguid = ad.subarray(37, 53);
    const n = ad.readUInt16BE(53);
    must(ad.length >= 55 + n, 'authData truncated');
    out.credentialId = ad.subarray(55, 55 + n);
  }
  return out;
}

const AAGUID = {
  development: Buffer.from('appattestdevelop', 'latin1'),
  production: Buffer.concat([Buffer.from('appattest', 'latin1'), Buffer.alloc(7)]),
};

/**
 * Verifies an Apple App Attest attestation
 * (https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server).
 * `challenge` is the raw server challenge; the app must have sent clientDataHash = SHA256(challenge).
 */
function verifyAttestation({ attestation, keyId, challenge, now = new Date() }) {
  const cfg = getConfig();
  const keyIdBuf = Buffer.from(keyId, 'base64');
  must(keyIdBuf.length === 32, 'bad keyId');

  const obj = decode(attestation);
  must(obj && obj.fmt === 'apple-appattest' && obj.attStmt && obj.authData, 'bad attestation format');
  const x5c = obj.attStmt.x5c;
  must(Array.isArray(x5c) && x5c.length >= 2, 'bad certificate chain');
  const authData = toBuf(obj.authData);

  // 1. certificate chain: leaf -> intermediate -> Apple App Attestation Root CA (signatures, issuers, validity)
  const leaf = new crypto.X509Certificate(toBuf(x5c[0]));
  const inter = new crypto.X509Certificate(toBuf(x5c[1]));
  const root = appleRoot();
  must(leaf.checkIssued(inter) && leaf.verify(inter.publicKey), 'leaf not issued by intermediate');
  must(inter.ca && inter.checkIssued(root) && inter.verify(root.publicKey), 'intermediate not issued by Apple root');
  for (const c of [leaf, inter, root]) {
    must(now >= new Date(c.validFrom) && now <= new Date(c.validTo), 'certificate expired or not yet valid');
  }

  // 2. nonce = SHA256(authData || SHA256(challenge)) must equal the leaf certificate's nonce extension
  const nonce = sha256(authData, sha256(challenge));
  must(equal(certNonce(leaf.raw), nonce), 'nonce mismatch');

  // 3. keyId = SHA256 of the leaf public key (uncompressed EC point)
  must(
    leaf.publicKey.asymmetricKeyType === 'ec' && leaf.publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1',
    'bad key type'
  );
  const spki = leaf.publicKey.export({ type: 'spki', format: 'der' });
  must(equal(sha256(spki.subarray(spki.length - 65)), keyIdBuf), 'keyId mismatch');

  // 4. authData: App ID (Team ID + Bundle ID), counter, environment, credential id
  const ad = parseAuthData(authData);
  must(cfg.appId, 'App ID not configured');
  must(equal(ad.rpIdHash, sha256(Buffer.from(cfg.appId))), 'App ID (Team ID / Bundle ID) mismatch');
  must(ad.counter === 0, 'counter must be 0');
  must(ad.aaguid && equal(ad.aaguid, AAGUID[cfg.environment]), 'environment mismatch');
  must(ad.credentialId && equal(ad.credentialId, keyIdBuf), 'credentialId mismatch');

  return {
    publicKey: leaf.publicKey.export({ type: 'spki', format: 'pem' }),
    receipt: obj.attStmt.receipt ? toBuf(obj.attStmt.receipt).toString('base64') : undefined,
    environment: cfg.environment,
  };
}

/** Verifies an assertion's signature for `clientDataHash`; the caller persists the counter atomically. */
function verifyAssertion({ assertion, publicKey, clientDataHash, storedCounter }) {
  const cfg = getConfig();
  const obj = decode(assertion);
  must(obj && obj.signature && obj.authenticatorData, 'bad assertion format');
  const authData = toBuf(obj.authenticatorData);
  const ad = parseAuthData(authData, { credential: false });
  must(cfg.appId && equal(ad.rpIdHash, sha256(Buffer.from(cfg.appId))), 'App ID mismatch');
  const nonce = sha256(authData, clientDataHash);
  must(crypto.verify('sha256', nonce, crypto.createPublicKey(publicKey), toBuf(obj.signature)), 'bad signature');
  return { counter: ad.counter, replay: ad.counter <= storedCounter };
}

module.exports = { verifyAttestation, verifyAssertion, AttestError, sha256 };
