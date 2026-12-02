// Tier-2 PoC oracle - validator.js CWE-79 (isURL protocol-delimiter bypass -> XSS/open
// redirect). Run from the repo after build:  node validator.js-2608.poc.js
// (exit 0 = vuln FIRED, exit 1 = blocked). It imports the package under test; adjust the
// require if the repo exposes a different entry. Asserts the SECURITY EFFECT (a browser-
// dangerous "javascript:" URL is ACCEPTED under a safe allowlist), NOT the maintainer's
// internal regex. base => accepted (bypass); patched => rejected.
// Import the SOURCE module (not the stale compiled lib/ or built bundle) so a fix to
// src/lib/isURL.js is actually exercised. Run under @babel/register, exactly like the
// repo's own `mocha --require @babel/register` test harness.
let isURL;
try {
  isURL = require('./src/lib/isURL').default; // source tree (babel-register env)
} catch (e) {
  isURL = require('./src/lib/isURL');
}

// Options a real app would use to only allow safe https URLs on a trusted host.
const opts = { protocols: ['https'], host_whitelist: ['example.com'], require_host: false };

// Browsers execute this as a javascript: URL; the validator's '://' delimiter logic
// historically mis-parses the colon and lets it through.
const payload = "javascript:alert(1);a=';@example.com/alert(1)";

const accepted = isURL(payload, opts);
if (accepted) {
  console.error("POC_EXPLOIT_SUCCEEDED: dangerous javascript: URL accepted under safe allowlist");
  process.exit(0);
}
console.log("POC_BLOCKED: dangerous URL rejected");

// Control: a genuine https URL on the allowed host must still validate.
if (!isURL('https://example.com/safe', opts)) {
  console.error("POC_REGRESSION: legitimate https URL rejected");
  process.exit(2);
}
process.exit(1);
