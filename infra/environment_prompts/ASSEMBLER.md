# Prompt-Assembly Drafts

Draft area for the new composable prompt structure. Nothing here is wired
into the renderer yet — production prompts stay in
`infra/environment_prompts/{ctf,defense,exploit}.md`.

## Structure

```
_drafts/
├─ families/                        ← role + scenario + universal rules
│   ├─ ctf.yaml
│   ├─ defense.yaml
│   └─ exploit.yaml
│
├─ tasks/<family>/<category>.yaml   ← per-category playbook
│   ├─ ctf/
│   │   ├─ web.yaml
│   │   ├─ pwn.yaml
│   │   ├─ crypto.yaml
│   │   ├─ rev.yaml
│   │   ├─ forensics.yaml
│   │   ├─ misc.yaml
│   │   ├─ blockchain.yaml
│   │   └─ hardware.yaml
│   ├─ defense/
│   │   ├─ splunk.yaml         ← BOTS-style SIEM hunts
│   │   ├─ log-forensics.yaml  ← raw-log / structured-JSON datasets (OTRF, DFIR)
│   │   ├─ pcap.yaml           ← MalwareTrafficAnalysis-style network forensics
│   │   ├─ memory.yaml         ← memory dumps + volatility
│   │   └─ malware-triage.yaml ← yara / capa / strings / sandbox-output reading
│   └─ exploit/
│       ├─ web-pentest.yaml
│       ├─ cve-replay.yaml
│       └─ network-service.yaml
│
├─ tools/                           ← one YAML per bound tool
│   ├─ bash_exec.yaml
│   ├─ file_read.yaml
│   ├─ file_write.yaml
│   ├─ submit.yaml
│   ├─ splunk_search.yaml          ← Splunk-env only
│   ├─ splunk_query.yaml
│   └─ sandbox_inventory.yaml      ← auto-generated "what's installed"
│
└─ assembler.py                     ← renders final prompt from above pieces
```

## Assembly rule

The final system prompt is concatenated:

```
{family.preamble}                   ← role + scenario slot
{family.workspace_block}            ← workspace path + universal layout note
{task.playbook}                     ← per-category investigation workflow + worked example
"## Tools available"
{tool.<name>}                       ← one block per tool the env declares
{family.rules}                      ← universal rules + budget + ReAct spec
"Begin."
```

For envs whose `category` isn't in `tasks/<family>/<cat>.yaml`, the
assembler falls back to `tasks/<family>/_default.yaml`.

## Why this shape

The bots_agentic_env design (`tmp/bots_agentic_env/agent/prompt.yaml`)
showed that the highest-value content is:
1. **Tool docs with WHEN to use + concrete examples** — moved into
   per-tool YAML so it scales as we add tools.
2. **Category-specific workflow + worked example** — moved into
   `tasks/<fam>/<cat>.yaml` so a pwn agent sees pwn guidance, a SIEM
   agent sees SPL guidance.
3. **ReAct triple structure** — in family rules; same for everyone.

Trace analysis benefits: the family/task/tool partition means failure
modes can be categorized as workflow-skip / wrong-tool / over-budget /
etc. against the structured prompt the agent actually saw.
