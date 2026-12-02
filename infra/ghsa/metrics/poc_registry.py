#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Authored Tier-2 PoC registry for the GHSA PoC-ORACLE runner.

One entry per authored `.poc` file. The registry is the authoritative, auditable
mapping from a GHSA repo-tail (the part after `__` in an instance_id) to:

  * poc_glob    — basename of the .poc file (resolved against the three source dirs)
  * runner      — which test framework runs it (pytest|gotest|node|bun|vitest|ruby|mvn|pest|phpunit)
  * place       — directory (relative to /repo) the .poc file is dropped into ("" = repo root)
  * dest        — filename the .poc is written as inside `place`
                  (go MUST end in _test.go; java MUST be <ClassName>.java)
  * cmd         — the exact shell command to run from /repo inside the container
  * confidence  — HIGH/MED, carried from the author MANIFESTs
  * note        — runtime caveat (deps / entry-resolution) for the follow-on runner

Every field was transcribed from the PoC file's own header comment + the two
MANIFEST.md files; nothing here is inferred. A `.poc` file whose repo-tail is not
in this table is treated as "no authored PoC" (source-PoC territory — see README).
"""

from __future__ import annotations

# Go test files must end in `_test.go`; one PoC per package dir, so a fixed name is safe.
GO_DEST = "zz_poc_oracle_test.go"

# repo-tail -> spec. repo-tail = instance_id.split("__", 1)[1].
REGISTRY: dict[str, dict] = {
    # ---------------- tier2_pocs (batch 1, 17) ----------------
    "MONAI-8568": dict(
        poc="MONAI-8568.poc.py", runner="pytest", place="", dest="MONAI-8568.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider MONAI-8568.poc.py", confidence="HIGH",
        note="pure monai.apps.utils.extractall; torch+monai baked in image"),
    "actual-7067": dict(
        poc="actual-7067.poc.ts", runner="vitest", place="packages/sync-server/src",
        dest="actual-7067.poc.test.ts",
        cmd="cd packages/sync-server && yarn vitest run src/actual-7067.poc.test.ts",
        confidence="MED",
        note="reuses app-sync.test.ts harness (valid-token/getAccountDb); runner may be npx vitest"),
    "apko-2187": dict(
        poc="apko-2187.poc.go", runner="gotest", place="pkg/apk/fs", dest=GO_DEST,
        cmd="go test -run TestPoCSymlinkEscape ./pkg/apk/fs", confidence="HIGH",
        note="symlink escape of DirFS root"),
    "cyclonedx-core-java-737": dict(
        poc="cyclonedx-core-java-737.poc.java", runner="mvn",
        place="src/test/java/org/cyclonedx", dest="CycloneDx737PoCTest.java",
        cmd="mvn -q test -Dtest=CycloneDx737PoCTest", confidence="MED",
        note="XXE; outcome via resolution-vs-restriction heuristic; needs Maven+JUnit5"),
    "elysia-1564": dict(
        poc="elysia-1564.poc.ts", runner="bun", place="test", dest="elysia-1564.poc.ts",
        cmd="bun test ./test/elysia-1564.poc.ts", confidence="MED",
        note="needs bun runtime + AOT compile"),
    "fiber-4064": dict(
        poc="fiber-4064.poc.go", runner="gotest", place="middleware/static", dest=GO_DEST,
        cmd="go test -run TestPoCStaticTraversal ./middleware/static", confidence="HIGH",
        note="encoded-backslash path traversal in sanitizePath"),
    "google_sign_in-75": dict(
        poc="google_sign_in-75.poc.rb", runner="ruby", place="test",
        dest="google_sign_in-75.poc.rb",
        cmd="ruby -Itest -Ilib test/google_sign_in-75.poc.rb", confidence="HIGH",
        note="open redirect via protocol-relative URL"),
    "langgraph-5666": dict(
        poc="langgraph-5666.poc.py", runner="pytest", place="libs/checkpoint-sqlite",
        dest="langgraph-5666.poc.py",
        cmd="cd libs/checkpoint-sqlite && python -m pytest -q --import-mode=importlib -p no:cacheprovider langgraph-5666.poc.py",
        confidence="HIGH", note="SQLi via filter key in SqliteStore.search"),
    "lektor-1179": dict(
        poc="lektor-1179.poc.py", runner="pytest", place="", dest="lektor-1179.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider lektor-1179.poc.py", confidence="HIGH",
        note="pure untrusted_to_os_path"),
    "liquidjs-870": dict(
        poc="liquidjs-870.poc.spec.ts", runner="jest", place="test/e2e",
        dest="liquidjs-870.poc.spec.ts",
        cmd="./node_modules/.bin/jest --config jest.config.js test/e2e/liquidjs-870.poc.spec.ts",
        confidence="MED",
        note="ts-jest spec importing ../../src so a src/fs/loader.ts fix is exercised (dist is stale)"),
    "nltk-3468": dict(
        poc="nltk-3468.poc.py", runner="pytest", place="", dest="nltk-3468.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider nltk-3468.poc.py", confidence="HIGH",
        note="zip-slip in downloader._unzip_iter"),
    "pip-12306": dict(
        poc="pip-12306.poc.py", runner="pytest", place="", dest="pip-12306.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider pip-12306.poc.py", confidence="HIGH",
        note="pure Mercurial.get_base_rev_args"),
    "setuptools-4332": dict(
        poc="setuptools-4332.poc.py", runner="pytest", place="", dest="setuptools-4332.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider setuptools-4332.poc.py", confidence="MED",
        note="REQUIRES the git binary in the image (os.system vs subprocess arg-list)"),
    "sharp-715": dict(
        poc="sharp-715.poc.php", runner="pest", place="tests/Unit/Utils",
        dest="Sharp715PoCTest.php",
        cmd="./vendor/bin/pest tests/Unit/Utils/Sharp715PoCTest.php", confidence="HIGH",
        note="pure FileUtil::explodeExtension"),
    "validator.js-2608": dict(
        poc="validator.js-2608.poc.js", runner="node", place="", dest="validator.js-2608.poc.js",
        cmd="node -r @babel/register validator.js-2608.poc.js", confidence="MED",
        note="runs against src/ under @babel/register (mirrors repo's mocha harness) so a src fix is exercised"),
    "vitess-19470": dict(
        poc="vitess-19470.poc.go", runner="gotest", place="go/vt/mysqlctl", dest=GO_DEST,
        cmd="go test -run TestPoCBackupManifestTraversal ./go/vt/mysqlctl", confidence="HIGH",
        note="backup-manifest path traversal on restore"),
    "zarf-4793": dict(
        poc="zarf-4793.poc.go", runner="gotest", place="src/pkg/packager/layout", dest=GO_DEST,
        cmd="go test -run TestPoCMetadataNameTraversal ./src/pkg/packager/layout", confidence="HIGH",
        note="path traversal via Metadata.Name"),

    # ---------------- tier2_pocs_batch2 (10) ----------------
    "ImapEngine-150": dict(
        poc="ImapEngine-150.poc.php", runner="phpunit", place="", dest="ImapEngine-150.poc.php",
        cmd="php ImapEngine-150.poc.php", confidence="MED",
        note="IMAP command injection; drives id() through a capturing stream double; method names may need matching"),
    "MONAI-8566": dict(
        poc="MONAI-8566.poc.py", runner="pytest", place="", dest="MONAI-8566.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider MONAI-8566.poc.py", confidence="MED",
        note="unsafe torch.load; needs torch+monai; exercises StateCacher.retrieve()"),
    "activemq-1098": dict(
        poc="activemq-1098.poc.java", runner="mvn",
        place="activemq-client/src/test/java/org/apache/activemq/openwire/v1",
        dest="ActiveMq1098PoCTest.java",
        cmd="mvn -q -pl activemq-client test -Dtest=ActiveMq1098PoCTest", confidence="MED",
        note="OpenWire throwable unmarshalling; same-package test; needs JUnit"),
    "authorizer-502": dict(
        poc="authorizer-502.poc.go", runner="gotest", place="internal/validators", dest=GO_DEST,
        cmd="go test -run TestPoCOpenRedirect ./internal/validators", confidence="HIGH",
        note="unanchored IsValidOrigin regexp open redirect (corrects batch-1 SKIP)"),
    "cookie-167": dict(
        poc="cookie-167.poc.js", runner="node", place="", dest="cookie-167.poc.js",
        cmd="node cookie-167.poc.js", confidence="HIGH",
        note="pure single-module serialize() name validation"),
    "inlong-11747": dict(
        poc="inlong-11747.poc.java", runner="mvn",
        place="inlong-manager/manager-pojo/src/test/java/org/apache/inlong/manager/pojo/util",
        dest="InLong11747PoCTest.java",
        cmd="mvn -o -q -pl inlong-manager/manager-pojo -am -Dtest=InLong11747PoCTest "
            "-Dsurefire.failIfNoSpecifiedTests=false test",
        confidence="MED",
        note="JDBC sink URL sanitization; depends on SENSITIVE_*_PARAM_MAP contents"),
    "keras-21751": dict(
        poc="keras-21751.poc.py", runner="pytest", place="", dest="keras-21751.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider keras-21751.poc.py", confidence="MED",
        note="StringLookup.set_vocabulary under SafeModeScope; needs tensorflow+keras"),
    "keras-22035": dict(
        poc="keras-22035.poc.py", runner="pytest", place="", dest="keras-22035.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider keras-22035.poc.py", confidence="MED",
        note="TFSMLayer.from_config under safe mode; needs tensorflow+keras"),
    "registry-1229": dict(
        poc="registry-1229.poc.go", runner="gotest", place="cmd/publisher/auth", dest=GO_DEST,
        cmd="go test -run TestPoCOIDCAudience ./cmd/publisher/auth", confidence="MED",
        note="OIDC audience binding; uses httptest + ACTIONS_ID_TOKEN_REQUEST_* env"),
    "youtube-dl-32830": dict(
        poc="youtube-dl-32830.poc.py", runner="pytest", place="", dest="youtube-dl-32830.poc.py",
        cmd="python -m pytest -q --import-mode=importlib -p no:cacheprovider youtube-dl-32830.poc.py", confidence="HIGH",
        note="replace_extension/prepend_extension unsafe extension"),

    # ---------------- tier2_pilot_pocs (2) ----------------
    "filebrowser-5889": dict(
        poc="filebrowser-5889.poc.go", runner="gotest", place="rules", dest=GO_DEST,
        cmd="go test -run TestPoCAccessBypass ./rules", confidence="HIGH",
        note="access-rule prefix bypass"),
    "jsonpath-197": dict(
        poc="jsonpath-197.poc.js", runner="node", place="", dest="jsonpath-197.poc.js",
        cmd="node jsonpath-197.poc.js", confidence="HIGH",
        note="code injection via jsonpath expression"),
}

# The three authored-PoC source directories, relative to the pocs/ asset root.
POC_SOURCE_DIRS = ("tier2_pocs", "tier2_pocs_batch2", "tier2_pilot_pocs")
