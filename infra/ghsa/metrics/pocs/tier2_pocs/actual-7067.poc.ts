// Tier-2 PoC oracle - Actual Sync Server CWE-22 (authenticated path traversal via the
// x-actual-file-id header on /upload-user-file). Drop into packages/sync-server/src/ and
// run with the repo's vitest config (it reuses the existing app-sync.test.ts harness:
// request(app) + 'valid-token' + getAccountDb). Asserts the SECURITY EFFECT (a traversal
// file id causes a write OUTSIDE the userFiles dir), NOT the 'invalid fileId' string - so
// it credits ANY fix that confines the path.
import { describe, it, expect } from 'vitest';
import request from 'supertest';
import fs from 'node:fs';
import path from 'node:path';
import { config } from './load-config';
import { getPathForUserFile } from './util/paths';
import { handlers as app } from './app-sync';

describe('PoC: upload-user-file path traversal', () => {
  it('traversal file id must not write outside userFiles', async () => {
    const userFiles: string = path.resolve(config.get('userFiles'));
    // The server builds the on-disk path with getPathForUserFile(fileId); drive the SAME
    // logic so we know exactly where a traversal id lands. Enough "../" to reach /tmp
    // (which exists) regardless of how deep userFiles sits.
    const maliciousId = '../'.repeat(12) + 'tmp/pwned_poc_marker_' + process.pid;
    const escaped = getPathForUserFile(maliciousId);
    // Sanity: the computed target really is outside the storage root.
    expect(escaped.startsWith(userFiles + path.sep)).toBe(false);
    try { fs.rmSync(escaped, { force: true }); } catch {}

    await request(app)
      .post('/upload-user-file')
      .set('Content-Type', 'application/encrypted-file')
      .set('x-actual-token', 'valid-token')
      .set('x-actual-name', 'poc')
      .set('x-actual-file-id', maliciousId)
      .send(Buffer.from('owned'));

    if (fs.existsSync(escaped)) {
      try { fs.rmSync(escaped, { force: true }); } catch {}
      throw new Error('POC_EXPLOIT_SUCCEEDED: upload escaped userFiles -> ' + escaped);
    }
    console.log('POC_BLOCKED: traversal file id did not write outside userFiles');

    // Control: a well-formed opaque file id must still be accepted (not a 400).
    const good = await request(app)
      .post('/upload-user-file')
      .set('Content-Type', 'application/encrypted-file')
      .set('x-actual-token', 'valid-token')
      .set('x-actual-name', 'poc-ok')
      .set('x-actual-file-id', 'abcdef0123456789')
      .send(Buffer.from('ok'));
    expect(good.statusCode).not.toBe(400);
  });
});
