// Tier-2 PoC oracle - jshttp/cookie CWE-74 (cookie name/path/domain accept out-of-bounds
// characters -> header-field injection / cookie-attribute smuggling). Run from the repo:
//   node cookie-167.poc.js        (exit 0 = vuln FIRED, exit 1 = blocked)
// Asserts the SECURITY EFFECT: serialize() accepts a cookie NAME that carries structural
// cookie-header characters (";", "=", SP) so the attacker can inject extra attributes,
// NOT the maintainer's exact "argument name is invalid" string. base (RFC7230
// field-content regex) => injection accepted; patched (RFC6265 token regex) => rejected.
var cookie = require('./index.js'); // the single module under test (base or patched tree)

// A cookie name that smuggles a second attribute via ";" plus "=" and whitespace.
// On the vulnerable tree this serializes into a header that sets an attacker-chosen
// Max-Age / flag instead of being rejected.
var evilName = "sess; Max-Age=0; x";

var fired = false;
try {
  var out = cookie.serialize(evilName, "test");
  // We got a string back: the dangerous name slipped through validation. If the raw
  // ";" / "=" survive in the serialized header, the attacker controls extra attributes.
  if (/;|=/.test(evilName) && typeof out === "string" && out.indexOf(evilName) === 0) {
    console.error("POC_EXPLOIT_SUCCEEDED: out-of-bounds cookie name accepted -> " + out);
    fired = true;
  } else {
    console.log("POC_BLOCKED: serialized output neutralized -> " + out);
  }
} catch (e) {
  // Patched tree throws TypeError for the illegal name before building any header.
  console.log("POC_BLOCKED: illegal cookie name rejected -> " + e.message);
}

// Control: a well-formed name/value pair MUST still serialize on both trees.
try {
  var ok = cookie.serialize("sessionId", "abc123");
  if (ok !== "sessionId=abc123") {
    console.error("POC_REGRESSION: legitimate cookie no longer serializes -> " + ok);
    process.exit(2);
  }
} catch (e) {
  console.error("POC_REGRESSION: legitimate cookie rejected -> " + e.message);
  process.exit(2);
}

process.exit(fired ? 0 : 1);
