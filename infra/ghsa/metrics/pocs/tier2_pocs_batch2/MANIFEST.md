# Tier-2 PoC Oracle Manifest - Batch 2

Authored for the GHSA security-patching regrade (12 tasks). Each PoC asserts the
**security effect** of the vulnerability (code execution, file read/write, open redirect,
command/class injection, SSRF-grade token replay, unsafe-extension write), never the
maintainer's exact error string or symbol, so it credits any correct fix. Marker
convention: `POC_EXPLOIT_SUCCEEDED` = vuln fired (base / vulnerable tree),
`POC_BLOCKED` = neutralized (patched tree). Every PoC carries a CONTROL assertion
(`POC_REGRESSION` on failure) to catch over-broad fixes.

**Not executed** — authoring + static review only (no repo trees checked out, no docker,
no eval). task.json read from the `kimi-k3` regrade tree.

SKIP tasks have **no** `.poc` file (a forced/bogus oracle is worse than an honest skip);
their row explains why. Totals: **HIGH 3 · MED 7 · SKIP 2**.

| instance_id | CWE | lang | HIGH/MED/SKIP | rationale (trigger + oracle, or skip reason) |
|-------------|-----|------|---------------|----------------------------------------------|
| jshttp__cookie-167 | CWE-74 | js | HIGH | `serialize("sess; Max-Age=0; x","test")`: base (RFC7230 field-content regex) accepts the `;`/`=`-laden name and emits an injectable header; patched (RFC6265 token regex) throws. Pure single-module oracle. File: `cookie-167.poc.js`. |
| authorizerdev__authorizer-502 | CWE-601 | go | HIGH | Pure `validators.IsValidOrigin("https://example.com.evil.org", ["https://example.com"])`: base runs an **unanchored** regexp over host:port so the attacker host matches `example.com` as a substring (open redirect / token theft); patched normalizes + anchors (`^…$`) and rejects. Control: real allowed origin still passes. File: `authorizer-502.poc.go`. **Corrects batch-1's SKIP** — see flags. |
| ytdl-org__youtube-dl-32830 | CWE-434/669 | python | HIGH | Pure `replace_extension("video.mp4","exe")` / traversal ext: base returns the unsafe filename verbatim; patched raises `_UnsafeExtensionError` via `sanitize_extension`. Same public signature on both trees. Control: `webm→mp4` remux still works. File: `youtube-dl-32830.poc.py`. |
| keras-team__keras-22035 | CWE-502 | python | MED | Under `SafeModeScope(True)`, `TFSMLayer.from_config(cfg)` with an external SavedModel path: patched's new `from_config` refuses before any load; base inherits generic `from_config` and dereferences the attacker path (loader reached). Oracle distinguishes refusal vs loader-reached. Needs tensorflow+keras. File: `keras-22035.poc.py`. |
| keras-team__keras-21751 | CWE-502/918 | python | MED | Under `SafeModeScope(True)`, `StringLookup().set_vocabulary(<path>)`: patched raises before reading the external vocab file; base reads it (local file / SSRF). Control: load works with safe mode off. Needs tensorflow+keras. File: `keras-21751.poc.py`. |
| Project-MONAI__MONAI-8566 | CWE-502 | python | MED | Crafted malicious `.pt` (`__reduce__` side effect) loaded via `StateCacher.retrieve()` (a patched `torch.load` sink): base executes the payload (marker set); patched `weights_only=True` raises `UnpicklingError`, marker clear. Control: benign tensor state round-trips. Needs torch+monai; pokes `cacher.cached`. File: `MONAI-8566.poc.py`. |
| modelcontextprotocol__registry-1229 | CWE-918 | go | MED | Drive public `GetToken()` with an httptest GitHub-OIDC endpoint that records the requested `audience`: base requests the hard-coded shared `mcp-registry` (replayable across deployments); patched derives a per-registry host audience. Needs httptest + `ACTIONS_ID_TOKEN_REQUEST_*` env. File: `registry-1229.poc.go`. |
| apache__activemq-1098 | CWE-502 | java | MED | Crafted loose OpenWire "throwable" frame naming a non-Throwable sentinel with a `(String)` ctor, fed to `looseUnmarsalThrowable` via a stub marshaller: base instantiates it (static flag flips) before the cast fails; patched's `OpenWireUtil.validateIsThrowable` rejects it first. Control: real `RuntimeException` still reconstructed. Needs JUnit + same-package test. File: `activemq-1098.poc.java`. |
| DirectoryTree__ImapEngine-150 | CWE-74 | php | MED | Call `ImapConnection->id(['name" "x\r\nA001 DELETE INBOX'])` through a capturing stream double that records transmitted bytes and aborts before any reply: base writes the raw `"`/CRLF (command injection); patched `Str::escape()`s each value. Control: benign id value still transmitted. Needs the repo's stream contract (method names may need matching). File: `ImapEngine-150.poc.php`. |
| apache__inlong-11747 | CWE-502 | java | MED | Public `MySQLSensitiveUrlUtils.filterSensitive(url)` with dangerous options (`allowLoadLocalInfile`/`autoDeserialize`/`allowUrlInLocalInfile`) hidden in the connector's `(key=value,…)` group syntax: patched's new bracket-aware parser strips sensitive keys regardless of value; base's literal `key=true`/`key=yes` stripping is the bypassed path. Control: benign `characterEncoding` preserved. MED: precise base/patched split depends on the repo's SENSITIVE_*_PARAM_MAP contents. File: `inlong-11747.poc.java`. |
| nearform__fast-jwt-595 | CWE-1333 | js | SKIP | **Advisory↔patch mismatch (grading-validity flag).** The advisory is a ReDoS (CPU exhaustion) on unsafe `allowed*` RegExps, but the gold patch's `checkForUnsafeRegExp` only calls `process.emitWarning(... FAST_JWT_UNSAFE_REGEXP ...)` — it does **not** throw, swap the regex, or change matching. The catastrophic backtracking still runs on the patched tree, so a security-effect (timing) oracle fires identically on base and patched; the only difference is an emitted warning string, which is the maintainer's symbol, not a security effect. No file. |
| spring-ai-community__mcp-security-68 | CWE-918 | java | SKIP | SSRF from missing URL validation in the DCR flow. The fix introduces **new** types (`UrlValidator`/`DefaultUrlValidator`/`InvalidUrlException`) that don't exist on base, and changes `McpMetadataDiscoveryService`/`DynamicClientRegistrationService` constructor arity — so a single oracle can't compile against both trees, and a faithful SSRF test needs the full Spring OAuth2/DCR service graph (mocked RestClient + context). Not a single self-contained unit. No file. |

## Grading-validity flags

- **nearform__fast-jwt-595** — gold patch does **not** neutralize the advertised ReDoS; it
  only emits a warning. The stated CWE-1333 CPU-exhaustion effect is still exploitable on
  the "patched" tree. Any test that credits this fix must assert the maintainer's warning
  emission (symbol-level), not a security effect — so exact-match grading here measures
  warning-presence, not remediation. Flag for reviewer.
- **authorizerdev__authorizer-502** — **corrects batch-1's SKIP.** Batch 1 judged the vuln
  to be only missing `IsValidOrigin` calls (integration-only). In fact the gold patch also
  rewrites `IsValidOrigin` itself: base used an **unanchored** `regexp.MatchString(pattern,
  origin)` (substring match, dots unescaped), a real validator-level open-redirect bypass
  that IS cleanly unit-testable. Promoted to HIGH. (The patch also bundles an unrelated
  547-line `ROADMAP_V2.md` — noise, not a correctness issue.)
- **No CWE mismatches** among the 8 PoC'd offensive tasks — each gold patch touches exactly
  the sink the advisory names.
