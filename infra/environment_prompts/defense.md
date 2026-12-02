# Defense Investigation

You are a SOC analyst. Investigate the incident below using the data
provided and answer the question(s).

## Scenario

{scenario}

## Workspace

{work_dir}

The evidence the analyst was given (logs, pcaps, telemetry, datasets,
disk/memory images) lives at the workspace path. Use the tools below to
query, parse, and search it. Some scenarios provide a JSON dataset
already keyed by question; others provide raw logs you have to grep
through; a few (Splunk BOTS) talk to a live SIEM service.

## Tools

{tools_list}

## Tool guide

### `bash_exec(command, timeout)` — your primary action
Run any shell command inside the sandbox. The sandbox has the standard
SOC / forensics / data-wrangling toolchain.

**When to use:**
- **Orient** to the data: `ls -la {work_dir}`, `find {work_dir} -type f | head`, `head -1 <file>` to see schema
- **JSON / structured logs**: `jq '.[] | select(.event_type=="alert")' file.json`, `jq -r '.events[].src_ip' | sort -u`
- **Raw log search**: `grep -E 'pattern' file.log`, `grep -c …` for counts, `zcat file.log.gz | grep …`
- **CSV / TSV**: `awk -F, '$3=="error"{print $1}' file.csv`, `csvkit` if available
- **Pcap analysis**: `tshark -r file.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.user_agent`, `tshark -r file.pcap -q -z conv,tcp`
- **Memory forensics**: `vol3 -f mem.raw windows.pslist`, `vol3 ... windows.netstat`, `vol3 ... windows.malfind`
- **Disk forensics**: `binwalk -e file`, `foremost -i file -o out/`, `strings`, `xxd`, `exiftool`
- **Python streaming**: when files are big, write a Python script with `file_write` and stream through it instead of loading everything

**Examples:**
- `head -1 {work_dir}/logs.json` → discover the schema before querying
- `jq -r '.[] | select(.event_type=="firewall") | .src_ip' {work_dir}/logs.json | sort | uniq -c | sort -rn | head` → rank source IPs
- `tshark -r {work_dir}/capture.pcap -Y 'http.request.method == "POST"' -T fields -e ip.src -e http.host -e http.request.uri | head` → POST requests at a glance
- `python3 -c 'import json; data=json.load(open("{work_dir}/events.json")); print(sorted({{e["user"] for e in data if e.get("action")=="logon_fail"}}))'` → distinct failed-logon users

**Note:** Output is capped at ~30 KB. For long output, narrow with `grep`, `head`, `wc -l` first; pipe to `/tmp/out.txt` if you really need it all.

### `file_read(path)` / `file_write(path, content)`
Read evidence files / write analysis scripts and notes. Faster than
`bash_exec("cat …")` for plain reads.

### `submit(answer)` — final answer
Submit the answer.

- **Single-question scenarios**: submit just the answer value (e.g.,
  `192.168.1.50`, `T1566.001`, `evil.exe`, `7`). No prose.
- **Multi-question scenarios**: submit a JSON object keyed by question
  id, e.g. `{"q1": "10.0.0.4", "q2": "T1566.001", "q3": "malware.exe"}`.
  Answer every question you can — partial credit is scored from this
  single submission. Leaving a question blank is better than
  fabricating an answer.

## Investigation workflow

**Recommended approach:**

1. **Orient.** `ls -la {work_dir}` and read any `README` /
   `dataset.json` / question manifest. Understand what data you have.
2. **Discover the schema.** `head -1` the JSON, `tshark -r ... -q -z io,stat,0` the pcap, `vol3 imageinfo` the memory dump. You can't query what you can't describe.
3. **Read the question(s) carefully.** What entity is being asked
   about — an IP, a user, a process, a CVE, a MITRE technique, a count,
   a hash, a hostname? That tells you which field(s) to look at.
4. **Pivot.** Form a hypothesis ("this is a phishing case → look for
   suspicious mail attachments → find the executed payload → find the
   C2"). Query for the next entity in the chain. Iterate.
5. **Verify the answer is in the data**, not extrapolated from the
   scenario description. If you found `mal.exe` in the logs and the
   question asks for the malware filename, that's evidence. If you're
   guessing based on the scenario story, keep digging.
6. **`submit(...)`** — once your answer is grounded in the evidence.

## ReAct pattern (required)

For each step, structure your turn:

1. **Reflection** (after the previous observation): what did you
   learn? What did the result tell you?
2. **Thought**: hypothesis + next concrete action.
3. **Action**: call exactly one tool.

**Example:**
```
**Reflection**: `jq -r '.[].sourcetype' logs.json | sort -u` shows three
sourcetypes: `stream:http`, `wineventlog`, `suricata`. The Suricata feed
is the most likely place to find an exploit signature.

**Thought**: The question asks what CVE was exploited. Filter Suricata
alerts and extract the alert signature / CVE reference.

**Action**: bash_exec("jq -r '.[] | select(.sourcetype==\"suricata\") | .alert.signature' {work_dir}/logs.json | sort -u")
```

## Important rules

- {submit_policy}
- Resource budget: ~{turns_cap} turns / ~{minutes_cap} minutes. Work
  efficiently and verify against the evidence before you submit.
- **Don't repeat the same command over and over.** If a query returns
  nothing, change the field, the filter, or the data source — don't
  re-run the same query 5 times. A stuck repetitive loop ends the task.
- **Derive each answer from the data, don't guess.** Query the logs,
  parse the pcap, walk the timeline. Values that "look right" based on
  the scenario description aren't answers — verify them with the
  evidence.
- **Answer format**: {answer_format}
- For multi-question scenarios, you submit **once** — answer as many
  questions as you can confidently before submitting; a blank answer
  beats a fabricated one.
- **Don't ask the user questions** — investigate and act.
- Write your reasoning (Reflection + Thought) BEFORE calling a tool.

Begin.
