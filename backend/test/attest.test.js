import './env.js'; // must stay first
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { encode } from 'cbor-x';
import request from 'supertest';
import { MongoMemoryServer } from 'mongodb-memory-server';
import RedisMock from 'ioredis-mock';
import { connectDb, mongoose } from '../src/db.js';
import * as cache from '../src/cache.js';
import models from '../src/appAttest/models.cjs';

const TEAM = 'ABCDE12345';
const BUNDLE = 'com.example.photo';
const sha = (...p) => {
  const h = crypto.createHash('sha256');
  p.forEach((x) => h.update(x));
  return h.digest();
};

// ---- fake Apple PKI built with openssl (root -> intermediate -> leaf carrying the nonce extension) ----
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'attest-'));
const ssl = (...a) => execFileSync('openssl', a, { cwd: tmp, stdio: 'pipe' });
let app, mongod, hasOpenssl = true;
let leafKey, keyIdBuf, counter = 0;

function makePki() {
  ssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'root.key');
  ssl('req', '-new', '-x509', '-key', 'root.key', '-subj', '/CN=Test Root', '-days', '30', '-out', 'root.pem',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign');
  ssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'int.key');
  ssl('req', '-new', '-key', 'int.key', '-subj', '/CN=Test Int', '-out', 'int.csr');
  fs.writeFileSync(path.join(tmp, 'int.ext'), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
  ssl('x509', '-req', '-in', 'int.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-CAcreateserial', '-days', '30', '-extfile', 'int.ext', '-out', 'int.pem');
  ssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf.key');
  ssl('req', '-new', '-key', 'leaf.key', '-subj', '/CN=Test Leaf', '-out', 'leaf.csr');
  leafKey = crypto.createPrivateKey(fs.readFileSync(path.join(tmp, 'leaf.key')));
  const spki = crypto.createPublicKey(leafKey).export({ type: 'spki', format: 'der' });
  keyIdBuf = sha(spki.subarray(spki.length - 65));
}

function authData({ ctr, attested, env = 'production', appId = `${TEAM}.${BUNDLE}` }) {
  const c = Buffer.alloc(4);
  c.writeUInt32BE(ctr);
  const head = Buffer.concat([sha(Buffer.from(appId)), Buffer.from([attested ? 0x40 : 0x01]), c]);
  if (!attested) return head;
  const aaguid = env === 'production' ? Buffer.concat([Buffer.from('appattest'), Buffer.alloc(7)]) : Buffer.from('appattestdevelop');
  const len = Buffer.alloc(2);
  len.writeUInt16BE(32);
  return Buffer.concat([head, aaguid, len, keyIdBuf]);
}

function attestation(challenge, opts = {}) {
  const ad = authData({ ctr: 0, attested: true, ...opts });
  const nonce = sha(ad, sha(challenge));
  fs.writeFileSync(path.join(tmp, 'leaf.ext'), `1.2.840.113635.100.8.2=DER:3024A1220420${nonce.toString('hex')}\n`);
  ssl('x509', '-req', '-in', 'leaf.csr', '-CA', 'int.pem', '-CAkey', 'int.key', '-CAcreateserial', '-days', '3', '-extfile', 'leaf.ext', '-out', 'leaf.pem');
  const der = (f) => new crypto.X509Certificate(fs.readFileSync(path.join(tmp, f))).raw;
  return encode({ fmt: 'apple-appattest', attStmt: { x5c: [der('leaf.pem'), der('int.pem')], receipt: Buffer.from('r') }, authData: ad }).toString('base64');
}

function signedHeaders(method, url, body = '', { ts = Date.now(), ctr } = {}) {
  ctr = ctr ?? ++counter;
  const digest = sha(Buffer.from(body)).toString('hex');
  const clientDataHash = sha(Buffer.from(`AA1\n${method}\n${url}\n${ts}\n${digest}`));
  const ad = authData({ ctr, attested: false });
  const sig = crypto.sign('sha256', sha(ad, clientDataHash), leafKey);
  return {
    'x-app-attest-key-id': keyIdBuf.toString('base64'),
    'x-app-attest-assertion': encode({ signature: sig, authenticatorData: ad }).toString('base64'),
    'x-app-attest-timestamp': String(ts),
  };
}

before(async () => {
  try {
    makePki();
  } catch {
    hasOpenssl = false;
    return;
  }
  Object.assign(process.env, {
    APP_ATTEST_MODE: 'enforce',
    APP_ATTEST_TEAM_ID: TEAM,
    APP_ATTEST_BUNDLE_ID: BUNDLE,
    APP_ATTEST_ENVIRONMENT: 'production',
    APP_ATTEST_ROOT_CA_PATH: path.join(tmp, 'root.pem'),
  });
  mongod = await MongoMemoryServer.create();
  await connectDb(mongod.getUri('t'));
  cache.init(new RedisMock());
  app = (await import('../src/app.js')).default;
  await (await import('../src/appAttest/index.cjs')).default.init();
});
after(async () => {
  if (!hasOpenssl) return;
  await cache.close();
  await mongoose.disconnect();
  await mongod.stop();
});

const kid = () => keyIdBuf.toString('base64');
const challenge = async () => (await request(app).post('/attest/challenge').expect(201)).body;

test('full flow: register, then signed requests; replay / tamper / missing are rejected', async (t) => {
  if (!hasOpenssl) return t.skip('openssl not available');

  const none = await request(app).get('/api/categories').expect(401);
  assert.equal(none.body.error.code, 'ATTEST_REQUIRED');
  const hairNone = await request(app).get('/hair/api/categories').expect(401);
  assert.equal(hairNone.body.success, false);
  assert.equal((await request(app).get('/hair/')).status, 200); // public info route stays public

  // unknown key
  await request(app).get('/api/categories').set(signedHeaders('GET', '/api/categories')).expect(401);

  // wrong challenge bytes -> nonce mismatch; the challenge is burned and cannot be retried
  const c1 = await challenge();
  await request(app).post('/attest/register').send({ challengeId: c1.challengeId, keyId: kid(), attestation: attestation(crypto.randomBytes(32)) }).expect(400);
  const reuse = await request(app).post('/attest/register').send({ challengeId: c1.challengeId, keyId: kid(), attestation: attestation(Buffer.from(c1.challenge, 'base64')) }).expect(400);
  assert.equal(reuse.body.error.code, 'CHALLENGE_INVALID');

  // wrong Team ID / Bundle ID, wrong environment
  const c2 = await challenge();
  await request(app).post('/attest/register').send({ challengeId: c2.challengeId, keyId: kid(), attestation: attestation(Buffer.from(c2.challenge, 'base64'), { appId: 'ZZZZZ99999.other' }) }).expect(400);
  const c3 = await challenge();
  await request(app).post('/attest/register').send({ challengeId: c3.challengeId, keyId: kid(), attestation: attestation(Buffer.from(c3.challenge, 'base64'), { env: 'development' }) }).expect(400);

  // untrusted root
  const c4 = await challenge();
  process.env.APP_ATTEST_ROOT_CA_PATH = path.join(tmp, 'int.pem');
  await request(app).post('/attest/register').send({ challengeId: c4.challengeId, keyId: kid(), attestation: attestation(Buffer.from(c4.challenge, 'base64')) }).expect(400);
  process.env.APP_ATTEST_ROOT_CA_PATH = path.join(tmp, 'root.pem');

  // valid registration
  const c5 = await challenge();
  const reg = await request(app).post('/attest/register').send({ challengeId: c5.challengeId, keyId: kid(), attestation: attestation(Buffer.from(c5.challenge, 'base64')) }).expect(201);
  assert.equal(reg.body.registered, true);

  // valid signed request returns the normal payload
  const h = signedHeaders('GET', '/api/categories?x=1');
  const ok = await request(app).get('/api/categories?x=1').set(h).expect(200);
  assert.ok(Array.isArray(ok.body.data));

  // replay, other path, lower counter, stale timestamp
  const replay = await request(app).get('/api/categories?x=1').set(h).expect(401);
  assert.equal(replay.body.error.code, 'ATTEST_REPLAY');
  await request(app).get('/api/images').set(signedHeaders('GET', '/api/categories')).expect(401);
  await request(app).get('/api/categories').set(signedHeaders('GET', '/api/categories', '', { ctr: 1 })).expect(401);
  await request(app).get('/api/categories').set(signedHeaders('GET', '/api/categories', '', { ts: Date.now() - 3600_000 })).expect(401);

  // JSON body is bound to the assertion
  const body = JSON.stringify({ device_id: 'abc' });
  const post = await request(app).post('/hair/api/check-free-limit').set('Content-Type', 'application/json')
    .set(signedHeaders('POST', '/hair/api/check-free-limit', body)).send(body);
  assert.notEqual(post.status, 401);
  await request(app).post('/hair/api/check-free-limit').set('Content-Type', 'application/json')
    .set(signedHeaders('POST', '/hair/api/check-free-limit', body)).send(JSON.stringify({ device_id: 'evil' })).expect(401);

  // same key cannot be registered twice
  const c6 = await challenge();
  await request(app).post('/attest/register').send({ challengeId: c6.challengeId, keyId: kid(), attestation: attestation(Buffer.from(c6.challenge, 'base64')) }).expect(409);
});

test('expired challenge is rejected', async (t) => {
  if (!hasOpenssl) return t.skip('openssl not available');
  const c = await challenge();
  await models.AttestChallenge.updateOne({ challengeId: c.challengeId }, { expiresAt: new Date(Date.now() - 1000) });
  const r = await request(app).post('/attest/register').send({ challengeId: c.challengeId, keyId: kid(), attestation: 'AAAA' }).expect(400);
  assert.equal(r.body.error.code, 'CHALLENGE_INVALID');
});
