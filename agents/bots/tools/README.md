# SOC Agent Tools

External intelligence tools for the Sec-ACE ReAct agent.

## Current Tools

| Tool | Source | API Key Required | Purpose |
|------|--------|------------------|---------|
| `splunk_search` | Splunk | N/A (env config) | Free-text keyword search |
| `splunk_query` | Splunk | N/A (env config) | Full SPL query execution |
| `submit` | Internal | No | Submit answer to evaluator |
| `cve_lookup` | NVD | Optional | CVE vulnerability details |
| `cve_search` | NVD | Optional | Search CVEs by keyword |
| `mitre_technique` | MITRE ATT&CK | No | Attack technique details |
| `mitre_search` | MITRE ATT&CK | No | Search techniques |
| `web_search` | Tavily | **Yes** (`TAVILY_API_KEY`) | Web search |
| `web_extract` | Tavily | **Yes** (`TAVILY_API_KEY`) | Extract/read a web page |
| `base64_decode` | Local | No | Decode base64-encoded strings |

## Installation

```bash
pip install requests httpx tavily-python

# Optional: For better MITRE ATT&CK support
pip install mitreattack-python
```

## Configuration

```bash
# Required: Tavily API key for web search & extract
export TAVILY_API_KEY="tvly-YOUR_API_KEY"   # Get from: https://tavily.com

# Optional: NVD API key (higher rate limits: 50 req/30s vs 5 req/30s)
export NVD_API_KEY="your-key"               # Get from: https://nvd.nist.gov/developers/request-an-api-key
```

## Tool Details

### Splunk Tools (`splunk_search`, `splunk_query`)

Core investigation tools. See main README for details.

### CVE Lookup (`cve_lookup`, `cve_search`)

Queries the National Vulnerability Database (NVD) REST API.

```python
from agent.tools import ExternalTools

tools = ExternalTools(tavily_api_key="tvly-...")

# Look up specific CVE
result = tools.cve_lookup("CVE-2017-16995")
# Returns: ID, description, CVSS score, severity, affected products, references

# Search by keyword
results = tools.cve_search("Apache Struts", severity="CRITICAL", limit=5)
```

### MITRE ATT&CK (`mitre_technique`, `mitre_search`)

Queries the MITRE ATT&CK knowledge base.

```python
# Look up technique by ID
result = tools.mitre_technique("T1059.001")  # PowerShell
# Returns: name, description, tactics, detection guidance, mitigations

# Search techniques
results = tools.mitre_search("credential dumping", limit=5)
```

### Web Search (`web_search`)

Search the web via Tavily, optimised for LLM agents.

```python
# Search for vendor info, malware details, etc.
result = tools.web_search("USB vendor ID 13fe")
result = tools.web_search("W97M.Empstage malware discovery date")
```

### Web Extract (`web_extract`)

Extract and read the full content of a specific web page via Tavily.

```python
# Read a CVE advisory page
result = tools.web_extract("https://nvd.nist.gov/vuln/detail/CVE-2017-16995")

# Read a Hybrid Analysis report (works, unlike VirusTotal which is JS-rendered)
result = tools.web_extract("https://www.hybrid-analysis.com/sample/HASH")
```

### Base64 Decode (`base64_decode`)

Decode base64-encoded strings found in Splunk logs (email bodies, registry data,
PowerShell commands, etc.). Pure computation, no API needed.

```python
result = tools.base64_decode("SGVsbG8gV29ybGQ=")
# Returns: "Hello World"
```

## Malware Hash Lookup Strategy

Many SOC questions require identifying malware from a file hash found in Splunk.
The recommended approach:

1. Find the hash in Splunk (via `splunk_search` or `splunk_query`)
2. Use `web_search` to search for the hash with context:
   `web_search("HASH_VALUE malware analysis")` or
   `web_search("HASH_VALUE site:hybrid-analysis.com")`
3. Use `web_extract` to read the Hybrid Analysis or threat intel page

**Note:** VirusTotal pages are JavaScript-rendered and cannot be read by `web_extract`.
Hybrid Analysis pages ARE readable and contain similar information.

## Potential Future Tools

These tools could improve accuracy on specific question types but require additional
API keys or infrastructure:

| Tool | Source | API Key | What it unlocks |
|------|--------|---------|-----------------|
| **MalwareBazaar** | abuse.ch | Yes (free) | Hash → malware family, first seen, tags. API: `https://bazaar.abuse.ch/api/` |
| **VirusTotal** | VirusTotal | Yes (free tier: 4 req/min) | Most comprehensive: family, language, relations, C2 domains, first seen |
| **Hybrid Analysis** | Hybrid Analysis | Yes (free) | Sandbox reports, behavioral analysis, YARA matches |
| **OTX AlienVault** | AlienVault | Yes (free) | IOC correlation, threat pulses |
| **ThreatFox** | abuse.ch | Yes (free) | IOC → malware family, C2 domains |
| **AbuseIPDB** | AbuseIPDB | Yes (free tier) | IP reputation and abuse reports |
| **Shodan** | Shodan | Yes (paid) | Internet-facing device/service info |

### MalwareBazaar API Details

- Endpoint: `POST https://mb-api.abuse.ch/api/v1/`
- Auth: `Auth-Key` HTTP header (get from https://bazaar.abuse.ch/api/#auth_key)
- Hash query: `query=get_info&hash=SHA256_HASH`
- Returns: malware signature, file type, YARA rules, delivery method, first seen
- Rate limit: Reasonable for eval workloads (not specified exactly)

### VirusTotal API Details

- Endpoint: `GET https://www.virustotal.com/api/v3/files/{hash}`
- Auth: `x-apikey` header
- Free tier: 4 requests/minute, 500/day
- Returns: detection names, malware family, relations (C2 domains), first seen,
  file metadata (author, language), behavioral reports

## Architecture

```
agent/tools/
├── __init__.py          # Package exports
├── splunk_tools.py      # Splunk search/query tools + submit
├── cve_tool.py          # NVD CVE lookup
├── mitre_tool.py        # MITRE ATT&CK queries
├── web_search_tool.py   # Tavily web search & extract
├── external_tools.py    # Combined interface + tool definitions
├── test_tools.py        # Test all tools locally
└── README.md            # This file
```

### Tool Definitions

Tools are defined in OpenAI function-calling format for LLM compatibility:

```python
from agent.tools import ALL_TOOLS, SPLUNK_TOOLS, EXTERNAL_TOOLS

# ALL_TOOLS = SPLUNK_TOOLS + [SUBMIT_TOOL] + EXTERNAL_TOOLS
# 10 tools total: splunk_search, splunk_query, submit,
#                 cve_lookup, cve_search, mitre_technique, mitre_search,
#                 web_search, web_extract, base64_decode
```

## Testing

```bash
# Test all external tools at once
python -m agent.tools.test_tools

# Test individual tools
python -m agent.tools.cve_tool
python -m agent.tools.mitre_tool
python -m agent.tools.web_search_tool
```

## Rate Limits

| API | Without Key | With Key |
|-----|-------------|----------|
| NVD | 5 req/30s | 50 req/30s |
| Tavily | N/A | 1000 searches/month (free tier) |

For benchmark runs with many questions, monitor your Tavily usage at https://tavily.com.
