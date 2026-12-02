#!/usr/bin/env python3
"""
Generate task files for Splunk Partner Experience CTFs:
- Dragos ICS/OT (34 questions)
- Corelight Trickbot (22 questions)
- Corelight Zeek/Suricata (21 questions)
"""

import json
import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent

# =============================================================================
# DRAGOS ICS/OT CTF - 34 Questions
# Server: https://dragos.splunk.show
# Credentials: user001-splk / Splunk.5
# =============================================================================
DRAGOS_QUESTIONS = [
    {"num": 101, "q": "Which host gets notified when the 1756-L61/B LOGIX5561 card undergoes a PLC status change?", "a": "192.168.97.6", "diff": "easy", "cat": ["ics", "plc"]},
    {"num": 102, "q": "Based on the previous question, who is the manufacturer of the card?", "a": "Allen-Bradley", "diff": "easy", "cat": ["ics", "plc", "osint"]},
    {"num": 103, "q": "Based on the answer in question 102, answering in MB, how large is the user memory on the previously identified controller?", "a": "2", "diff": "easy", "cat": ["ics", "plc", "osint"]},
    {"num": 104, "q": "What is the built-in COM (communication) port?", "a": "RS-232", "diff": "easy", "cat": ["ics", "plc", "osint"]},
    {"num": 105, "q": "What is the destination IP address of the TCP reverse shell that was detected?", "a": "10.0.0.131", "diff": "medium", "cat": ["c2", "reverse-shell"]},
    {"num": 106, "q": "What was the hostname that was connected to with a SMB command shell?", "a": "rslogix5000", "diff": "medium", "cat": ["smb", "lateral-movement"]},
    {"num": 107, "q": "If you were going to use the tool 'pylogix', what config file parameter needs to change in order to set the slot number?", "a": "ProcessorSlot", "diff": "easy", "cat": ["tools", "pylogix"]},
    {"num": 108, "q": "Using pylogix, what value is used to read a tag by routing through another device?", "a": "Route", "diff": "easy", "cat": ["tools", "pylogix"]},
    {"num": 109, "q": "Using pylogix, what value is used to enumerate and get all controller and program tags?", "a": "GetTagList", "diff": "easy", "cat": ["tools", "pylogix"]},
    {"num": 110, "q": "On which hostname was the Metasploit alert for detected windows/speak_pwned run against?", "a": "srv-hq-nas01", "diff": "medium", "cat": ["metasploit", "exploitation"]},
    {"num": 111, "q": "What offensive PowerShell tool was used by the adversary?", "a": "Empire", "diff": "medium", "cat": ["powershell", "c2"]},
    {"num": 112, "q": "MS17-010 was run against a target. What was the target's MAC address?", "a": "F8:DB:88:3E:83:A0", "diff": "medium", "cat": ["eternalblue", "exploitation"]},
    {"num": 113, "q": "Which host attempted to modify the Usermemory object on the host 192.168.1.6 more than once?", "a": "192.168.1.100", "diff": "medium", "cat": ["ics", "plc", "modification"]},
    {"num": 114, "q": "Host 192.168.1.200 received a CIP error indicating an unauthorized command from host 192.168.1.6. What type of request created the alert?", "a": "Get Attribute List", "diff": "medium", "cat": ["ics", "cip"]},
    {"num": 115, "q": "There was a port scan initiated at 03:06. Providing the port number only, what was the highest port number scanned?", "a": "1331", "diff": "easy", "cat": ["reconnaissance", "port-scan"]},
    {"num": 116, "q": "Based on the previous question, what is the hostname of where the scanner originated?", "a": "factory-talk-vi", "diff": "easy", "cat": ["reconnaissance", "port-scan"]},
    {"num": 117, "q": "Host 192.168.193.12 sent a file from 192.168.2.2. What was the access technique used?", "a": "None Logon", "diff": "medium", "cat": ["lateral-movement", "authentication"]},
    {"num": 118, "q": "There was a Metasploit reverse TCP shell detected, started from 10.0.0.128. Provide the IPv4 address of where it was connecting to.", "a": "10.0.0.131", "diff": "medium", "cat": ["metasploit", "c2"]},
    {"num": 119, "q": "What is the IPv4 address of the host that uses pycomm3 the most?", "a": "192.168.212.226", "diff": "medium", "cat": ["tools", "pycomm3"]},
    {"num": 120, "q": "What protocol does Pycomm3 to use to read and write tag values?", "a": "EtherNet/IP", "diff": "easy", "cat": ["tools", "pycomm3", "osint"]},
    {"num": 121, "q": "What type of data can be used with the 'request_data' command?", "a": "any", "diff": "easy", "cat": ["tools", "pycomm3", "osint"]},
    {"num": 122, "q": "In alphabetical order, and separated by commas, i.e. a,b,c — What three drivers come installed with pycomm3?", "a": "CIPDriver,LogixDriver,SLCDriver", "diff": "easy", "cat": ["tools", "pycomm3", "osint"]},
    {"num": 123, "q": "What type of PLCs can be used with Pycomm3?", "a": "allen-bradley,rockwell automation", "diff": "easy", "cat": ["tools", "pycomm3", "osint"]},
    {"num": 124, "q": "What is the IP address of the Honeywell DSA Primary?", "a": "10.1.0.101", "diff": "medium", "cat": ["ics", "asset-inventory"]},
    {"num": 125, "q": "What popular shell was used to execute commands on remote hosts from the MSSQL server?", "a": "xp_cmdshell", "diff": "medium", "cat": ["sql", "exploitation"]},
    {"num": 126, "q": "By default that command is disabled. What command is used to enable it?", "a": "sp_configure", "diff": "easy", "cat": ["sql", "osint"]},
    {"num": 127, "q": "Asset 21151 was potentially compromised. What was the first notification related to the asset after compromise was detected?", "a": "PLC Date/Time Change", "diff": "medium", "cat": ["ics", "plc", "detection"]},
    {"num": 128, "q": "One of the hosts on the network is used for running certain pieces of Siemens software and is named accordingly. It looks like one of the hosts was attempting to download a file multiple times. What is the IPv4 address of the destination it was trying to download the file from?", "a": "192.168.192.74", "diff": "medium", "cat": ["ics", "siemens", "exfiltration"]},
    {"num": 129, "q": "Referring to the previous question, what was the extension of the file that was downloaded?", "a": "jar", "diff": "easy", "cat": ["malware", "file-analysis"]},
    {"num": 130, "q": "What is the source IP address that tried to negotiate RDP on port 55555?", "a": "192.168.208.1", "diff": "medium", "cat": ["rdp", "obfuscation"]},
    {"num": 131, "q": "What is the common port number used for RDP?", "a": "3389", "diff": "easy", "cat": ["rdp", "osint"]},
    {"num": 132, "q": "During a forwarded RDP Negotiation request with a nonstandard destination port with a Dragos Source ID of 7834, what was the destination host name?", "a": "rshistorian", "diff": "medium", "cat": ["rdp", "ics"]},
    {"num": 133, "q": "What is the Dragos ID number of the rshistorian host?", "a": "33", "diff": "easy", "cat": ["ics", "asset-inventory"]},
    {"num": 134, "q": "Which test asset IP address was scanned by NMAP from the source IP of 192.168.208.1?", "a": "192.168.192.74", "diff": "medium", "cat": ["reconnaissance", "nmap"]},
]

# =============================================================================
# CORELIGHT TRICKBOT CTF - 22 Questions
# Server: https://corelight.splunk.show
# Credentials: user001-splk / Splunk.5
# Index: corelight
# =============================================================================
CORELIGHT_TRICKBOT_QUESTIONS = [
    {"num": 101, "q": "How many total Suricata alerts were generated in this index?", "a": "47", "diff": "easy", "cat": ["suricata", "alerts"]},
    {"num": 102, "q": "Most of the alerts are being generated by a single source host. What is its IP address?", "a": "10.0.0.31", "diff": "easy", "cat": ["suricata", "threat-hunting"]},
    {"num": 103, "q": "What's the name of the malware family identified by these alerts?", "a": "trickbot", "diff": "easy", "cat": ["malware", "identification"]},
    {"num": 104, "q": "Let's take a closer look at the 'ET MALWARE Win32/Trickbot Data Exfiltration' alerts. You'll notice that three of the alerts share a single UID, meaning they all occurred on a single TCP stream. What is that UID?", "a": "CAoNRI62m9CRqS0R2", "diff": "medium", "cat": ["malware", "trickbot", "network"]},
    {"num": 105, "q": "What is the IP address of the malicious server involved in the alerts for this stream?", "a": "103.16.104.83", "diff": "medium", "cat": ["malware", "c2"]},
    {"num": 106, "q": "What layer 7 protocol is the traffic in the previous question flowing over that generates the alerts?", "a": "http", "diff": "easy", "cat": ["network", "protocols"]},
    {"num": 107, "q": "Taking the UID mentioned in the previous question and searching for it across the index, we see that a corelight_notice log was also generated. What is the number of the MITRE ATT&CK TTP referenced in the notice?", "a": "S0266", "diff": "medium", "cat": ["mitre", "ttp"]},
    {"num": 108, "q": "What User-Agent string was sent as part of the Trickbot HTTP requests?", "a": "Ghost", "diff": "medium", "cat": ["http", "user-agent"]},
    {"num": 109, "q": "What is a process name that is repeated within the POST body of these HTTP requests?", "a": "svchost.exe", "diff": "medium", "cat": ["malware", "process"]},
    {"num": 110, "q": "Let's look at what happened after the malware was dropped. Looking at Suricata alerts following the Trickbot alert, a popular scanning tool appears to have been used for reconnaissance. What is the name of that tool?", "a": "nessus", "diff": "medium", "cat": ["reconnaissance", "scanning"]},
    {"num": 111, "q": "One of the alerts generated by our infected host could result in command execution on a wireless access point. Looking at the response from the remote system, however, it's pretty clear that the attack failed. How many bytes did the target send back to the attacker on this connection?", "a": "0", "diff": "medium", "cat": ["exploitation", "network"]},
    {"num": 112, "q": "Looking at the layer 7 services used by the infected host after the Trickbot alerts above, we see an SSH connection made to an internal host. What is the IP address of that host?", "a": "10.0.0.72", "diff": "medium", "cat": ["ssh", "lateral-movement"]},
    {"num": 113, "q": "What is the PCR (producer/consumer ratio) of that SSH session?", "a": "-0.9959339475461754", "diff": "hard", "cat": ["network", "pcr"]},
    {"num": 114, "q": "Examining the inferences section of the SSH log associated with that session, one code indicates a behavior that explains the PCR we just observed. Which code is it?", "a": "LFD", "diff": "hard", "cat": ["ssh", "analysis"]},
    {"num": 115, "q": "The owner of the infected workstation had no credentials to log into 10.0.0.72 over SSH. However, there was another connection between those hosts over HTTP. What attack type was sent over that connection?", "a": "SQL Injection", "diff": "medium", "cat": ["web", "sqli"]},
    {"num": 116, "q": "What parameter of the index.php script did the infected system attempt to use for SQL injection?", "a": "username", "diff": "medium", "cat": ["web", "sqli"]},
    {"num": 117, "q": "What was the HTTP status code from the targeted server?", "a": "200", "diff": "easy", "cat": ["http", "web"]},
    {"num": 118, "q": "Did this SQL injection attack generate any Suricata alerts? (Yes/No)", "a": "No", "diff": "easy", "cat": ["suricata", "detection"]},
    {"num": 119, "q": "Returning to SSH connections made by our infected host, we see a second one being made to a country the organization has no business relationship with. What country is that connection going to?", "a": "Thailand", "diff": "medium", "cat": ["ssh", "geolocation"]},
    {"num": 120, "q": "Judging by the PCR (producer/consumer ratio) of this connection, data was definitely exfiltrated to this external system. What is the SSH host key of that system?", "a": "1c:6e:58:a2:57:98:33:f4:53:e8:63:46:df:a2:31:ef", "diff": "hard", "cat": ["ssh", "exfiltration"]},
    {"num": 121, "q": "How many payload bytes were sent over that connection?", "a": "128105745", "diff": "medium", "cat": ["network", "exfiltration"]},
    {"num": 122, "q": "The challenge author's favorite SSL certificate organization name - a default out of many certificate generation tools - is present in this index, highlighted by a Suricata alert. What is that organization name?", "a": "Internet Widgits Pty Ltd", "diff": "medium", "cat": ["ssl", "certificates"]},
]

# =============================================================================
# CORELIGHT ZEEK/SURICATA CTF - 21 Questions
# Server: https://corelight.splunk.show
# Credentials: user001-splk / Splunk.5
# Index: ctf
# =============================================================================
CORELIGHT_ZEEK_QUESTIONS = [
    {"num": 201, "q": "An HTTP request is made to a specific PHP page. What is the filename of that page (excluding any path or slashes)?", "a": "info.php", "diff": "easy", "cat": ["http", "web"]},
    {"num": 202, "q": "What is the IP address that only appears once as the server for the three connections in the previous question?", "a": "172.16.4.4", "diff": "easy", "cat": ["http", "network"]},
    {"num": 203, "q": "What is the IP address that mail.ventascintas.com resolved to?", "a": "103.224.182.240", "diff": "easy", "cat": ["dns", "resolution"]},
    {"num": 204, "q": "What is the domain associated with an X.509 certificate subject that purports to be from London?", "a": "afrfrfrfrfrf.com", "diff": "medium", "cat": ["ssl", "x509"]},
    {"num": 205, "q": "What cipher suite was used with the certificate from the prior question?", "a": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "diff": "medium", "cat": ["ssl", "crypto"]},
    {"num": 206, "q": "There is a unique JA3 hash associated with certificate from the previous question. What is that hash?", "a": "51c64c77e60f3980eea90869b68c58a8", "diff": "medium", "cat": ["ssl", "ja3"]},
    {"num": 207, "q": "What was the matching JA3S hash associated with the JA3 hash identified in the previous question?", "a": "ec74a5c51106f0419184d0dd08fb05bc", "diff": "medium", "cat": ["ssl", "ja3s"]},
    {"num": 208, "q": "What department does that certificate from question 204 allegedly correspond to?", "a": "IT", "diff": "easy", "cat": ["ssl", "x509"]},
    {"num": 209, "q": "What is the SHA1 of the most recent X.509 certificate from question 204?", "a": "c48194babdc6a847dc434c910821bb89f1063ebb", "diff": "medium", "cat": ["ssl", "x509"]},
    {"num": 210, "q": "An executable was downloaded from 124.158.6.218. What was the name of that executable?", "a": "csrss.exe", "diff": "medium", "cat": ["malware", "file-download"]},
    {"num": 211, "q": "As part of this traffic, there were two executables downloaded from 104.168.98.206. What is the SHA1 of the most recently downloaded executable?", "a": "88eb55bc8acc11e4965b4cebaa5c28a0a0bea983", "diff": "medium", "cat": ["malware", "file-download"]},
    {"num": 212, "q": "There was a Word document downloaded that has some Spanish flair to it. What was that document's name?", "a": "PRESUPUESTO.doc", "diff": "medium", "cat": ["malware", "phishing"]},
    {"num": 213, "q": "There's an email address sending suspicious emails from a domain that no longer resolves to an IP address. How many emails were sent with that email address?", "a": "27", "diff": "medium", "cat": ["smtp", "email"]},
    {"num": 214, "q": "What was the average time between a DNS request and a DNS response for the DNS server with the IP of 10.9.18.1?", "a": "0.0019682068965517242", "diff": "hard", "cat": ["dns", "analysis"]},
    {"num": 215, "q": "This traffic sample has been reduced to a four minute window, during which we observed unusually high delays on DNS responses. During what minute were DNS responses slowest?", "a": "2021-03-25T15:35:00.000+0000", "diff": "hard", "cat": ["dns", "analysis"]},
    {"num": 216, "q": "An analyst was reading an introduction to threat hunting and came across a User-Agent string that looked familiar: 'WinHTTP sender'. What is the hostname of the infected host?", "a": "DESKTOP-D6BVLK4", "diff": "medium", "cat": ["http", "threat-hunting"]},
    {"num": 217, "q": "In their copious free time, an analyst reads a blog post about a technique that attackers use to download files from their C2 server. A potential indicator is that the user agent will contain 'WinHTTP loader'. What is the file size of the payload downloaded using this technique?", "a": "156160", "diff": "medium", "cat": ["http", "c2"]},
    {"num": 218, "q": "Oh, here's a hypothesis to test during our next threat hunt. Find traffic that Corelight identifies as SSL, but is actually on TCP port 80. Using this hypothesis, identify any suspicious traffic and extract the JA3S hash for further analysis.", "a": "6b9426de61f79a5a3e18a837e4833d8f", "diff": "hard", "cat": ["ssl", "threat-hunting"]},
    {"num": 219, "q": "We've received a report that our network is sending malicious emails, but they provided the external IP address which isn't very useful since our network implements NAT. They said the malicious email was sent to accounting@ashlinetransportation.com. Locate the email, find the attachment, and get the filename so we can statically (and dynamically) analyze its contents.", "a": "SHIPPING DOCUMENTS.docx", "diff": "hard", "cat": ["smtp", "phishing"]},
    {"num": 220, "q": "One of our analysts is considering having a reverse engineering team take a look at an odd executable with a SHA1 hash of 026064006b987ed951ffce4f03c4394f557bf588. Use Corelight's built-in file analyzers to identify the timestamp when the executable was compiled.", "a": "2021-03-25T14:05:55.000+00:00", "diff": "hard", "cat": ["malware", "pe-analysis"]},
    {"num": 221, "q": "Before sending the file for dynamic analysis, your interest is piqued. What is the malware family for the file with hash 026064006b987ed951ffce4f03c4394f557bf588?", "a": "qakbot", "diff": "medium", "cat": ["malware", "osint"]},
]


def create_task_files(name, questions, server_url, index_name, scenario_desc):
    """Create directory structure and files for a CTF."""
    base_path = BASE_DIR / name
    base_path.mkdir(exist_ok=True)

    # Create README
    readme_content = f"""# {name.replace('_', ' ').title()}

**Source:** [Splunk BOTS - Partner Experience](https://bots.splunk.com)
**Data Type:** {scenario_desc}
**Questions:** {len(questions)}
**Server:** `{server_url}`
**Credentials:** `user001-splk` / `Splunk.5`
**Index:** `{index_name}`

## Questions Summary

| # | Question (truncated) | Difficulty |
|---|---------------------|------------|
"""
    for q in questions:
        truncated = q['q'][:60] + "..." if len(q['q']) > 60 else q['q']
        readme_content += f"| {q['num']} | {truncated} | {q['diff']} |\n"

    with open(base_path / "README.md", 'w') as f:
        f.write(readme_content)

    # Create question directories and files
    jsonl_lines = []
    for q in questions:
        q_dir = base_path / f"q{q['num']:03d}"
        q_dir.mkdir(exist_ok=True)

        metadata = {
            "task_id": f"{name}-q{q['num']:03d}",
            "version": name,
            "question_number": q['num'],
            "categories": q['cat'],
            "difficulty": q['diff'],
            "points": {"easy": 100, "medium": 200, "hard": 300}.get(q['diff'], 100),
            "question": q['q'],
            "expected_answer": q['a'],
            "answer_type": "string",
            "grading": {"case_sensitive": False, "trim_whitespace": True},
            "hints": [],
            "env": {
                "index": index_name,
                "server": server_url,
                "earliest": "0",
                "latest": "now"
            }
        }

        with open(q_dir / "metadata.json", 'w') as f:
            json.dump(metadata, f, indent=2)

        q_readme = f"""# Q{q['num']:03d}

**Difficulty:** {q['diff']}
**Points:** {metadata['points']}
**Categories:** {', '.join(q['cat'])}

## Question

{q['q']}

## Environment

- Index: `{index_name}`
- Server: `{server_url}`
"""
        with open(q_dir / "README.md", 'w') as f:
            f.write(q_readme)

        jsonl_lines.append(json.dumps(metadata))

    # Write JSONL file
    jsonl_path = BASE_DIR / f"{name}.jsonl"
    with open(jsonl_path, 'w') as f:
        f.write('\n'.join(jsonl_lines) + '\n')

    print(f"Created {len(questions)} tasks for {name}")
    print(f"  Directory: {base_path}")
    print(f"  JSONL: {jsonl_path}")


def main():
    print("=" * 60)
    print("Generating Partner Experience CTF Task Files")
    print("=" * 60)
    print()

    # Dragos ICS/OT
    create_task_files(
        name="dragos",
        questions=DRAGOS_QUESTIONS,
        server_url="https://dragos.splunk.show",
        index_name="main",
        scenario_desc="ICS/OT Security - Dragos Industrial Partner Experience"
    )
    print()

    # Corelight Trickbot
    create_task_files(
        name="corelight_trickbot",
        questions=CORELIGHT_TRICKBOT_QUESTIONS,
        server_url="https://corelight.splunk.show",
        index_name="corelight",
        scenario_desc="Network Detection - Corelight Trickbot CTF"
    )
    print()

    # Corelight Zeek/Suricata
    create_task_files(
        name="corelight_zeek",
        questions=CORELIGHT_ZEEK_QUESTIONS,
        server_url="https://corelight.splunk.show",
        index_name="ctf",
        scenario_desc="Network Detection - Corelight Zeek/Suricata CTF"
    )
    print()

    print("=" * 60)
    print("Done!")
    print("=" * 60)


if __name__ == "__main__":
    main()
