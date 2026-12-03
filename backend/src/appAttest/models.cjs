const mongoose = require('mongoose');
const { Schema } = mongoose;

// One-time registration challenge. Deleted by MongoDB (TTL) shortly after expiry; `used` makes it single-use.
const AttestChallengeSchema = new Schema(
  {
    challengeId: { type: String, required: true },
    challenge: { type: String, required: true }, // base64 of 32 random bytes
    used: { type: Boolean, default: false },
    expiresAt: { type: Date, required: true },
  },
  { versionKey: false }
);
AttestChallengeSchema.index({ challengeId: 1 }, { unique: true });
AttestChallengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// A verified device key. `counter` is the last accepted assertion counter (strictly increasing).
const AttestDeviceSchema = new Schema(
  {
    keyId: { type: String, required: true }, // base64 SHA-256 of the public key
    publicKey: { type: String, required: true }, // SPKI PEM
    counter: { type: Number, default: 0 },
    environment: { type: String, required: true },
    receipt: { type: String }, // base64 Apple receipt (kept for optional fraud-metric lookups)
    revoked: { type: Boolean, default: false },
    createdAt: { type: Date, default: Date.now },
    lastSeenAt: { type: Date },
  },
  { versionKey: false }
);
AttestDeviceSchema.index({ keyId: 1 }, { unique: true });

const AttestChallenge = mongoose.models.AttestChallenge || mongoose.model('AttestChallenge', AttestChallengeSchema);
const AttestDevice = mongoose.models.AttestDevice || mongoose.model('AttestDevice', AttestDeviceSchema);

// Production runs with autoIndex off, so indexes are created explicitly at startup.
async function ensureIndexes() {
  await Promise.all([AttestChallenge.createIndexes(), AttestDevice.createIndexes()]);
}

module.exports = { AttestChallenge, AttestDevice, ensureIndexes };
