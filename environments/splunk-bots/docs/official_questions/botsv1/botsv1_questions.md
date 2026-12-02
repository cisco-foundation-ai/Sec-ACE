# BOTSv1 Official Questions Reference

**Scenario:** Wayne Enterprises Security Operations Center
**Index:** `botsv1`
**Total Questions:** 29

---

## Scenario 1: Web Site Defacement (17 Questions)

> GCPD has found evidence online that the website www.imreallynotbatman.com hosted on Wayne Enterprise's IP address space has been compromised. The Po1s0n1vy group aims to deface websites to embarrass victims.

| # | Question | Answer |
|---|----------|--------|
| 1 | What is the likely IPv4 address of someone from the Po1s0n1vy group scanning imreallynotbatman.com for web application vulnerabilities? | `40.80.148.42` |
| 2 | What company created the web vulnerability scanner used by Po1s0n1vy? | `Acunetix` |
| 3 | What content management system is imreallynotbatman.com likely using? | `Joomla` |
| 4 | What is the name of the file that defaced the imreallynotbatman.com website? | `poisonivy-is-coming-for-you-batman.jpeg` |
| 5 | This attack used dynamic DNS to resolve to the malicious IP. What FQDN is associated with this attack? | `prankglassinebracket.jumpingcrab.com` |
| 6 | What IPv4 address has Po1s0n1vy tied to domains that are pre-staged to attack Wayne Enterprises? | `23.22.63.114` |
| 7 | What IPv4 address is likely attempting a brute force password attack against imreallynotbatman.com? | `23.22.63.114` |
| 8 | What is the name of the executable uploaded by Po1s0n1vy? | `3791.exe` |
| 9 | What is the MD5 hash of the executable uploaded? | `AAE3F5A29935E6ABCC2C2754D12A9AF0` |
| 10 | GCPD reported that if initial compromise fails, Po1s0n1vy sends spear phishing email with custom malware. What is the SHA256 hash of this malware? | `c99131e0169171935c5ac32615ed6261` |
| 11 | What special hex code is associated with the customized malware? | `53 74 65 76 65 20 42 72 61 6e 74 27 73 20 42 65 61 72 64 20 69 73 20 61 20 70 6f 77 65 72 66 75 6c 20 74 68 69 6e 67 2e 20 46 69 6e 64 20 74 68 69 73 20 6d 65 73 73 61 67 65 20 61 6e 64 20 61 73 6b 20 68 69 6d 20 74 6f 20 62 75 79 20 79 6f 75 20 61 20 62 65 65 72 21 21 21` |
| 12 | What was the first brute force password used? | `12345678` |
| 13 | One of the passwords is James Brodsky's favorite Coldplay song (6 chars). Which is it? | `yellow` |
| 14 | What was the correct password for admin access to the CMS? | `batman` |
| 15 | What was the average password length used in the brute forcing attempt? | `6` |
| 16 | How many seconds elapsed between brute force identifying correct password and compromised login? | `92.17` |
| 17 | How many unique passwords were attempted in the brute force attempt? | `412` |

---

## Scenario 2: Ransomware (12 Questions)

> Bob Smith found a USB drive in the parking lot, plugged it into his workstation (we8105desk), and opened a Word document called "Miranda_Tate_unveiled.dotm". This triggered Cerber ransomware.

| # | Question | Answer |
|---|----------|--------|
| 1 (201) | What was the most likely IPv4 address of we8105desk on 24AUG2016? | `192.168.250.100` |
| 2 (202) | Among Suricata signatures detecting Cerber, which alerted fewest times? Signature ID only. | `2816763` |
| 3 (203) | What FQDN does Cerber ransomware direct user to at end of encryption phase? | `cerberhhyed5frqa.xmfir0.win` |
| 4 (204) | What was the first suspicious domain visited by we8105desk on 24AUG2016? | `solidaritedeproximite.org` |
| 5 (205) | VB script execution - what is the length of the field containing the script pre-pended by launching .exe? | `4490` |
| 6 (206) | What is the name of the USB key inserted by Bob Smith? | `MIRANDA_PRI` |
| 7 (207) | What is the IPv4 address of the file server connected during ransomware outbreak? | `192.168.250.20` |
| 8 (208) | How many distinct PDFs did the ransomware encrypt on the remote file server? | `257` |
| 9 (209) | The VBscript launches 121214.tmp. What is the ParentProcessId of this initial launch? | `3968` |
| 10 (210) | How many .txt files were encrypted in Bob Smith's Windows profile? | `406` |
| 11 (211) | What is the name of the file containing the Cerber cryptor code? | `mhtr.jpg` |
| 12 (212) | What obfuscation technique does the ransomware encryptor file likely use? | `Steganography` |

---

## Key Data Sources

| Sourcetype | Use Case |
|------------|----------|
| `stream:http` | HTTP traffic, POST data, brute force analysis |
| `suricata` | IDS alerts, malware signatures |
| `WinEventLog:Microsoft-Windows-Sysmon/Operational` | Process creation, file modifications |
| `fgt_utm` | Fortigate UTM logs, malware detection |
| `WinRegistry` | USB device tracking |
| `stream:dns` | DNS queries |

---

## Key SPL Patterns

### Brute Force Analysis
```spl
index="botsv1" sourcetype="stream:http" http_method="POST" dest_ip="192.168.250.70" form_data=*username*passwd*
| rex field=form_data "passwd=(?<userpassword>\w+)"
| stats count by userpassword
```

### Password Length Average
```spl
| rex field=form_data "passwd=(?<userpassword>\w+)"
| eval pwlen=len(userpassword)
| stats avg(pwlen) AS avglen
| eval avglen=round(avglen,0)
```

### Time Between Events
```spl
| rex field=form_data "passwd=(?<userpassword>\w+)"
| search userpassword=batman
| transaction userpassword
| table duration
```

---

*Source: Sean-Everett/Splunk-Boss_of_the_SOC_v1*
