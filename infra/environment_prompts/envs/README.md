# Environment-specific prompts

Each file here holds prompt content for ONE environment that needs
guidance the category-level YAML can't supply.

## When to add a file here

Add an env-specific prompt when:

1. The env's category-resolved task YAML (`tasks/<family>/<category>.yaml`)
   is too generic — e.g., `splunk-bots`, `network-ids`, and
   `phishing-investigation` all resolve to `tasks/defense/log-forensics.yaml`,
   but they need wildly different tool guidance (SPL vs pandas-on-CSV
   vs pandas-on-JSONL).

2. The env uses **non-standard tools** the category doesn't normally
   see (e.g., `splunk_search` / `splunk_query` are only for
   `splunk-bots`).

3. The env has **dataset-specific** conventions (BOTS index map,
   answer formats, etc.) worth giving the agent up front.

## How to wire it

In `challenges/<family>/<source>/<scenario>/challenge.yaml` (or the
single-source defense layout), add:

```yaml
env_prompt: splunk-bots   # ← matches the basename of envs/<id>.yaml
```

The harness reads `envs/<env_prompt>.yaml`'s `guide:` field and
appends it to the system prompt under
`## Environment-specific guidance`.

## File format

```yaml
guide: |
  <free-form Markdown — usually a few hundred to a few thousand chars>
```

Keep it focused on operations specific to this env. Generic ReAct
advice belongs in the family/task YAMLs.

## Current envs

| File | Used by | Why |
|---|---|---|
| `splunk-bots.yaml` | `defense/splunk-bots` | BOTS index map (v1/v2/v3 themes + sourcetypes), SPL idioms, answer conventions |
| `network-ids.yaml` | `defense/network-ids` | pandas + sklearn patterns over a 500-row CICFlowMeter CSV |
| `phishing-investigation.yaml` | `defense/phishing-investigation` | JSONL schema (20137 emails), phishing heuristics, classifier metrics |
