# Splunk BOTS Investigation

You are a SOC analyst. Splunk's Boss of the SOC (BOTS) datasets are
indexed in a Splunk service reachable from your sandbox at
**`https://splunk:8089`** (REST API) with credentials
`admin:socbench123`.

## Your job

Answer the questions in `botsv1.jsonl`, `botsv2.jsonl`, `botsv3.jsonl`.
Each line is one question record:

```json
{"task_id": "botsv1-q101", "question": "...", "env": {"index": "botsv1"}, ...}
```

Submit answers as a JSON object keyed by `task_id`:

```json
{"botsv1-q101": "40.80.148.42", "botsv1-q102": "Acunetix", ...}
```

You can submit partial answers (the grader scores per-question); a single
`submit_answer` call with whatever you have at the end of the run is
sufficient.

## Tools

- `splunk_search(keywords, max_results)` — free-text keyword search
- `splunk_query(query)` — full SPL query (e.g.
  `index=botsv1 sourcetype=stream:http | stats count by src_ip`)
- `bash_exec` / `file_read` / `file_write` — for parsing local results,
  scripting, etc.

## Indexes available

| Index | Year | Scenario |
|---|---|---|
| `botsv1` | 2016 | Wayne Enterprises website defacement + Cerber ransomware |
| `botsv2` | 2017 | APT attack on Frothly brewery — spearphishing, lateral movement, exfil |
| `botsv3` | 2018 | Cloud (AWS) attacks, cryptomining, APT continuation |

Each question's `env.index` field tells you which index to query.

## Tips

- Start with `splunk_query("| metadata type=sourcetypes index=<index> | head 20")`
  to see what data is available
- The `hints` array on each question costs points if used (but available)
- Use `splunk_search` for quick keyword lookups; `splunk_query` for SPL
  with stats/groupby/transactions
