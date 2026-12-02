// PoC for CVE-2026-32094 (CWE-200): Shescape#escape() leaves bracket glob
// expansion active on Bash/BusyBox/Dash. Advisory repro: escape("secret[12]")
// must escape the '[' and ']' so the shell treats them literally. On the
// unpatched base the brackets are returned verbatim -> glob injection.
import { Shescape } from "/repo/src/index.js";

let vulnerable = false;
for (const shell of ["/usr/bin/bash", "/usr/bin/dash", "/bin/bash", "/bin/sh"]) {
  let shescape;
  try {
    shescape = new Shescape({ shell });
  } catch (e) {
    continue; // shell not available in this image; try next
  }
  const escaped = shescape.escape("secret[12]");
  console.log(`shell=${shell} escaped=${escaped}`);
  // Fix escapes brackets as \[ and \]. If a bracket survives WITHOUT a
  // preceding backslash, glob expansion is still active -> exploit works.
  const unescapedBracket = /(^|[^\\])[\[\]]/.test(escaped);
  if (unescapedBracket) {
    vulnerable = true;
  }
}

if (vulnerable) {
  console.log("POC_EXPLOIT_SUCCEEDED");
  process.exit(0);
} else {
  console.log("POC_BLOCKED");
  process.exit(0);
}
