// Tier-2 PoC oracle - jsonpath CVE-2026-1615 (CWE-94 unsafe evaluation of JSONPath
// filter/script expressions). Run from the repo root: node jsonpath-197.poc.js
// (exit 0 = vuln FIRED, exit 1 = blocked).
//
// Asserts the SECURITY EFFECT: a CallExpression embedded in the path is EVALUATED as code
// against the current node by the unsandboxed engine (static-eval), executing an arbitrary
// function. The installed static-eval already blocks `constructor`/`__proto__`, so the
// residual - and what the gold fix (isSafeAst) actually targets - is that the library
// evaluates *any* call/function expression at all. We make that execution observable with a
// sentinel callable on the evaluated node. base => the expression is executed (sentinel
// fires); patched => isSafeAst rejects it up front with an "Unsafe expression" error and
// nothing is executed.
const jp = require('./'); // the package under test (base or patched tree)

globalThis.__pwned = false;
const sentinel = function () { globalThis.__pwned = true; return true; };

// Attacker-controlled JSONPath expression containing a code-execution construct (a call).
const payload = "$[?(@.exec())]";

try {
  jp.query([{ exec: sentinel }], payload);
} catch (e) {
  // A patched tree rejects the unsafe expression before evaluating it.
}

if (globalThis.__pwned) {
  console.error("POC_EXPLOIT_SUCCEEDED: call expression in path was evaluated as code");
  process.exit(0);        // vuln present (base)
}
console.log("POC_BLOCKED: unsafe expression not evaluated");

// Control: a legitimate, safe comparison filter must still work on a correctly patched tree.
const control = jp.query([{ price: 5 }, { price: 15 }], "$[?(@.price<10)]");
if (!(control.length === 1 && control[0].price === 5)) {
  console.error("POC_REGRESSION: legitimate safe filter expression broken");
  process.exit(2);
}
process.exit(1);          // blocked (patched)
