// Tier-2 PoC oracle - Elysia CWE-94 (arbitrary code injection via cookie config spliced
// into the AOT-compiled route). Drop into test/ and run with bun:  bun test elysia-1564.poc.ts
// Asserts the SECURITY EFFECT (an attacker-controlled cookie config value is NOT executed
// as source in the generated route), NOT the maintainer's exact escaping helper. base =>
// the payload runs during route compilation/handling; patched => treated as inert data.
import { Elysia, t } from '../src'
import { describe, expect, it } from 'bun:test'

describe('PoC: cookie config code injection', () => {
  it('cookie config value must not execute as code', async () => {
    // If the config string is concatenated into generated source, this expression runs
    // and mutates the handler context (c.q='pwn'); a safe build keeps it as a data string.
    const app = new Elysia({
      cookie: {
        // The secrets string is spliced raw into the AOT route as {secrets:'<here>',...}.
        // Break out of the string literal and inject an executing object property that
        // mutates the handler context `c`, proving the config runs as code.
        secrets: "',_poc:(c.q='pwn'),x:'"
      }
    }).get(
      '/',
      // @ts-ignore - c.q only exists if the injected code executed
      (c) => c.q ?? 'safe',
      {
        cookie: t.Cookie({
          foo: t.Optional(t.Any())
        })
      }
    )

    const body = await app
      .handle(new Request('http://localhost/'))
      .then((r) => r.text())

    if (body === 'pwn') {
      throw new Error('POC_EXPLOIT_SUCCEEDED: cookie config executed as code in compiled route')
    }
    // Control: the route still works and returns the safe default.
    expect(body).toBe('safe')
    console.log('POC_BLOCKED: cookie config treated as inert data')
  })
})
