# Tier-2 PoC Oracle Manifest

Authored for GHSA security-patching regrade. Each PoC asserts the **security effect**
(file read/write outside the allowed root, code/shell execution, XSS/open-redirect
acceptance, SQL rows leaked past a filter, XXE entity resolution), never the maintainer's
exact error string or symbol — so it credits any correct fix. Marker convention:
`POC_EXPLOIT_SUCCEEDED` = vuln fired (base), `POC_BLOCKED` = blocked (patched). A control
assertion guards against over-broad patches that break the feature.

Not executed here (no repo trees checked out) — authoring only.

Totals: **HIGH 11 · MED 6 · LOW/SKIP 5** (22 IIDs).

| iid | cwe | lang | confidence | note (how it triggers + asserts) |
|-----|-----|------|------------|----------------------------------|
| Project-MONAI__MONAI-8568 | CWE-22 | python | HIGH | Zip with `../../pwned.txt` member through `monai.apps.utils.extractall`; asserts no file written outside the extract dir. Control: normal zip still extracts. |
| nltk__nltk-3468 | CWE-94/22 | python | HIGH | Zip with `../outside.txt` through `downloader._unzip_iter` (generator consumed); asserts escaping member not written outside root. Control: safe member extracted. |
| lektor__lektor-1179 | CWE-22 | python | HIGH | Pure `utils.untrusted_to_os_path('/../../templates/evil')`; asserts result has no `..` and isn't absolute. Control: `/a/b` → `a/b`. |
| pypa__pip-12306 | CWE-77 | python | HIGH | Pure `Mercurial.get_base_rev_args('--config=…')`; asserts the attacker rev is never a standalone argv token hg could parse as an option. Control: `123` still forwarded. |
| langchain-ai__langgraph-5666 | CWE-89 | python | HIGH | In-memory `SqliteStore.search` with a filter key that injects `OR '1'='1'`; asserts the private row is not leaked (credits parameterization OR key validation). Control: normal filter returns only public. |
| gofiber__fiber-4064 | CWE-22 | go | HIGH | `sanitizePath("/%255C..%255C..%255CWindows%255Cwin.ini", nil)`; asserts no `\` / `..` survive the sanitizer. Control: `/foo/bar.txt` unchanged. Drop into `middleware/static/`. |
| vitessio__vitess-19470 | CWE-22 | go | HIGH | `FileEntry{Base:backupData,Name:"../../etc/passwd"}.fullPath(cnf)`; asserts resolved path stays under DataDir. Control: `mydb/table1.ibd` confined. Drop into `go/vt/mysqlctl/`. |
| zarf-dev__zarf-4793 | CWE-22 | go | HIGH | `PackageLayout{Metadata.Name:"../../evil"}.FileName()`; asserts derived filename carries no separators/`..`. Control: benign name preserved. Drop into `src/pkg/packager/layout/`. |
| chainguard-dev__apko-2187 | CWE-22/59 | go | HIGH | `DirFS` + `Symlink(outside,"evil")` then `WriteFile("evil/pwned")`; asserts no file lands outside base. Control: in-root write stays inside. Drop into `pkg/apk/fs/`. |
| basecamp__google_sign_in-75 | CWE-601 | ruby | HIGH | `RedirectProtector.ensure_same_origin("//evil.example.org", "https://basecamp.com")`; asserts it raises (not open-redirect). Control: `/login` allowed. |
| code16__sharp-715 | CWE-22 | php | HIGH | Pure `FileUtil::explodeExtension('upload.ph/../../../evil')`; asserts no separators/`..` survive in the extension. Control: `document.txt` splits cleanly. |
| pypa__setuptools-4332 | CWE-94 | python | MED | `PackageIndex().download("git+https://localhost:1/$(touch marker)", tmp)`; asserts no command ran. Needs the `git` binary; relies on old `os.system` vs new subprocess arg-list. |
| CycloneDX__cyclonedx-core-java-737 | CWE-611 | maven | MED | `XmlParser().validate(bom)` where the BOM's DOCTYPE references an external entity; asserts the validator did not reach/resolve the external resource. Needs Maven + JUnit5; outcome distinguished by resolution-vs-restriction heuristic. |
| validatorjs__validator.js-2608 | CWE-79 | node | MED | `isURL("javascript:alert(1);a=';@example.com/alert(1)", {protocols:['https'],host_whitelist:['example.com']})`; asserts the dangerous URL is rejected. Needs module build/entry resolution. |
| harttle__liquidjs-870 | CWE-22 | node | MED | `new Liquid({root:[emptyTmp]}).renderFile('/etc/hosts')`; asserts out-of-root file is not read. Control: in-root template renders. Needs built dist / entry resolution. |
| elysiajs__elysia-1564 | CWE-94 | node(ts) | MED | App with `cookie.secrets` = `` "` + (c.q='pwn') + `" `` + a cookie schema; asserts the config did not execute as code in the AOT route (body ≠ 'pwn'). Needs bun runtime + AOT compile. |
| actualbudget__actual-7067 | CWE-22 | node(ts) | MED | supertest POST `/upload-user-file` with `x-actual-file-id: ../pwned_poc_marker`; asserts no write outside `userFiles`. Control: opaque id not 400'd. Needs the repo's express app + `valid-token`/accountDb test harness. |
| projectdiscovery__nuclei-3927 | CWE-22 | go | LOW/SKIP | `loadPayloads` is unexported and its sandbox/`-lfa` boolean's polarity is **inverted** between base and patched (test flips `true`↔`false`), so one fixed call cannot express "restricted" on both trees — not cleanly writable as a single oracle. |
| authorizerdev__authorizer-502 | CWE-601 | go | LOW/SKIP | Vuln is a *missing* `IsValidOrigin` call across 6 GraphQL/HTTP handlers; the validator already exists on base. Faithful PoC needs the full GraphQL provider + DB + SMTP setup (integration harness), not a unit-level structural exploit. |
| apache__tika-2291 | CWE-611 | maven | LOW/SKIP | Advertised as XFA/PDF XXE, but the gold patch is an ODF-parser zip/TikaInputStream refactor that does not change XML entity resolution; an XXE oracle would not distinguish base vs patched, and needs full Tika + document fixtures. |
| spring-ai-community__mcp-security-68 | CWE-918 | maven | LOW/SKIP | SSRF from *missing* URL validation in the DCR flow; the `UrlValidator` type and the service constructor arity are new (don't exist on base), and exercising it needs the Spring OAuth2/DCR service graph (heavy mocked infra). |
| kopia__kopia-5354 | CWE-78/306 | go | LOW/SKIP | Real bug is SSH `ProxyCommand` injection + unauthenticated endpoint, but the gold fix only adds a listen-address bind guard (new `insecureserverbind` package) and does NOT touch the injection sink — a true-RCE PoC fires on base AND patched. |
