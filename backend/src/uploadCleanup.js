import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';

const { UPLOADS_DIR } = createRequire(import.meta.url)('./hair/config/paths.js');

const MAX_AGE_MS = 24 * 60 * 60 * 1000; // 24 hours
const SWEEP_EVERY_MS = 60 * 1000; // check every minute

// Deletes user-uploaded files in UPLOADS_DIR (only) once they are 24h old.
// Based on file mtime, so it keeps working correctly across restarts.
export async function sweepUploads(dir = UPLOADS_DIR, maxAgeMs = MAX_AGE_MS, now = Date.now()) {
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return 0; // folder doesn't exist yet
  }
  let removed = 0;
  for (const e of entries) {
    if (!e.isFile()) continue;
    const file = path.join(dir, e.name);
    try {
      const { mtimeMs } = await fs.stat(file);
      if (now - mtimeMs >= maxAgeMs) {
        await fs.unlink(file);
        removed++;
      }
    } catch {
      // already gone / in use: retry next sweep
    }
  }
  return removed;
}

export function startUploadCleanup() {
  const run = () => sweepUploads().catch((e) => console.error('[upload-cleanup]', e.message));
  run();
  setInterval(run, SWEEP_EVERY_MS).unref();
}
