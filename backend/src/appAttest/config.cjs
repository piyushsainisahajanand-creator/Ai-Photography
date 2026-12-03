// App Attest settings, read from the environment on every call (dotenv is loaded by src/config.js before the app starts).
const int = (v, d) => (v === undefined || v === '' ? d : parseInt(v, 10));

function getConfig() {
  const e = process.env;
  const teamId = (e.APP_ATTEST_TEAM_ID || '').trim();
  const bundleId = (e.APP_ATTEST_BUNDLE_ID || '').trim();
  return {
    // Master switch: APP_ATTEST_ENABLED=false (or 0/off/no/disabled) turns App Attest off completely. Default: on.
    enabled: !['false', '0', 'off', 'no', 'disabled'].includes((e.APP_ATTEST_ENABLED || 'true').trim().toLowerCase()),
    teamId,
    bundleId,
    appId: teamId && bundleId ? `${teamId}.${bundleId}` : '',
    // 'production' (App Store / TestFlight) or 'development' (Xcode builds). One value; the attestation AAGUID must match it.
    environment: (e.APP_ATTEST_ENVIRONMENT || 'production').trim().toLowerCase(),
    // 'enforce' rejects every unverified request. 'monitor' only logs failures (temporary rollout aid for app versions already in the field).
    mode: (e.APP_ATTEST_MODE || 'enforce').trim().toLowerCase(),
    challengeTtlSeconds: int(e.APP_ATTEST_CHALLENGE_TTL_SECONDS, 300),
    clockSkewSeconds: int(e.APP_ATTEST_CLOCK_SKEW_SECONDS, 300),
    rootCaPath: (e.APP_ATTEST_ROOT_CA_PATH || '').trim(), // optional override; default is the bundled Apple root
  };
}

function configProblems(c = getConfig()) {
  const p = [];
  if (!c.enabled) return p;
  if (!/^[A-Z0-9]{10}$/.test(c.teamId)) p.push('APP_ATTEST_TEAM_ID must be your 10-character Apple Team ID');
  if (!/^[A-Za-z0-9.-]+$/.test(c.bundleId)) p.push('APP_ATTEST_BUNDLE_ID is missing or invalid');
  if (!['production', 'development'].includes(c.environment)) p.push('APP_ATTEST_ENVIRONMENT must be production or development');
  if (!['enforce', 'monitor'].includes(c.mode)) p.push('APP_ATTEST_MODE must be enforce or monitor');
  return p;
}

module.exports = { getConfig, configProblems };
