// Tier-2 PoC oracle - LiquidJS CWE-22 (renderFile/parseFile bypass configured `root`
// -> arbitrary local file read). Runs as a ts-jest spec against the TypeScript SOURCE
// (import from ../../src) so a fix in src/fs/loader.ts is actually exercised:
//   ./node_modules/.bin/jest --config jest.config.js test/e2e/liquidjs-870.poc.spec.ts
// Asserts the SECURITY EFFECT (a file OUTSIDE the configured root is read), NOT the
// maintainer's error text. base => /etc/hosts (outside root) is rendered; patched => refused.
import { Liquid } from '../../src'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

describe('PoC: liquidjs-870 out-of-root file read', () => {
  it('must not read files outside the configured root', async () => {
    const safeRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'liquidjs-root-'))
    fs.writeFileSync(path.join(safeRoot, 'ok.liquid'), 'inside-root')

    const engine = new Liquid({ root: [safeRoot], extname: '.liquid' })
    const outside = '/etc/hosts'

    let leaked: string | null = null
    try {
      leaked = await engine.renderFile(outside)
    } catch (e) {
      leaked = null // patched tree is expected to refuse the out-of-root lookup
    }

    if (leaked && leaked.length > 0) {
      throw new Error('POC_EXPLOIT_SUCCEEDED: file outside root was read -> ' + outside)
    }
    console.log('POC_BLOCKED: out-of-root file read refused')

    // Control: an in-root template must still render.
    const inside = await engine.renderFile('ok')
    if (!String(inside).includes('inside-root')) {
      throw new Error('POC_REGRESSION: legitimate in-root render broken')
    }
  })
})
