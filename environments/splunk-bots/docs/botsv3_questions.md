# BOTSv3 Official Questions Reference

This document compiles all official Boss of the SOC v3 questions from multiple writeup sources.

## Sources

| Source | Author | URL | Coverage |
|--------|--------|-----|----------|
| **Website (clo.ng)** | Chris Long | https://clo.ng/blog/bots-part1/ | 58 questions (Parts 1-6) |
| **GitHub (chan2git)** | chan2git | https://github.com/chan2git/splunk-bots | 30 questions (Q200-Q313) |

---

## Question Summary

| Series | Question Range | Topic Areas | Count |
|--------|---------------|-------------|-------|
| 1 (Intro) | Q1 | Intro/Warmup | 1 |
| 200 | Q200-Q225 | AWS, IAM, S3, Crypto Mining, Symantec | ~20 |
| 300 | Q300-Q333 | O365, Phishing, Malware, Linux, C2 | ~18 |

**Total: ~58 questions**

---

## All Questions by Official ID

### Q1 (Question 1) - Intro
**Question:** This is a simple question to get you familiar with submitting answers. What is the name of the company that makes the software that you are using for this competition?

**Answer:** `splunk`

---

## 200 Series - AWS & Infrastructure

### Q200 (Question 2)
**Question:** List out the IAM users that accessed an AWS service (successfully or unsuccessfully) in Frothly's AWS environment?

**Answer guidance:** Comma separated without spaces, in alphabetical order.

**SPL:**
```spl
index=botsv3 sourcetype=aws:cloudtrail userIdentity.type=IAMUser
| stats values(userName)
```

**Answer:** `bstoll,btun,splunk_access,web_admin`

---

### Q201 (Question 3)
**Question:** What field would you use to alert that AWS API activity have occurred without MFA (multi-factor authentication)?

**Answer guidance:** Provide the full JSON path.

**Answer:** `userIdentity.sessionContext.attributes.mfaAuthenticated`

---

### Q202 (Question 4)
**Question:** What is the processor number used on the web servers?

**Answer guidance:** Include any special characters/punctuation.

**SPL:**
```spl
index=botsv3 sourcetype=hardware
```

**Answer:** `E5-2676`

---

### Q203 / Q204 (Question 5)
**Question:** Bud accidentally makes an S3 bucket publicly accessible. What is the event ID of the API call that enabled public access?

**SPL:**
```spl
index=botsv3 sourcetype=aws:cloudtrail (putbucketacl OR "put-bucket-acl")
```

**Answer:** `ab45689d-69cd-41e7-8705-5350402cf7ac`

---

### Q204 / Q206 (Question 6)
**Question:** What is the name of the S3 bucket that was made publicly accessible?

**Answer:** `frothlywebcode`

---

### Q205 (Question 7)
**Question:** What is Bud's username?

**Answer:** `bstoll`

---

### Q206 / Q207 (Question 7 alt)
**Question:** What is the name of the text file that was successfully uploaded into the S3 bucket while it was publicly accessible?

**SPL:**
```spl
index=botsv3 sourcetype=aws:s3:accesslogs bucket_name=frothlywebcode operation="REST.PUT.OBJECT" http_status=200
| table request_uri
```

**Answer:** `OPEN_BUCKET_PLEASE_FIX.txt`

---

### Q207 (Question 8)
**Question:** What is the size (in megabytes) of the .tar.gz file that was successfully uploaded into the S3 bucket while it was publicly accessible?

**Answer guidance:** Round to two decimal places.

**Answer:** `2.93`

---

### Q208 (Question 16)
**Question:** What is the FQDN of the endpoint that is running a different Windows operating system edition than the others?

**SPL:**
```spl
index=botsv3 sourcetype=winhostmon source=operatingsystem
| table OS, host
| dedup host
```

**Answer:** `BSTOLL-L.froth.ly`

---

### Q209 (Question 9)
**Question:** A Frothly endpoint exhibits signs of coin mining activity. What is the name of the first/second process to reach 100 percent CPU processor utilization time from this activity on this endpoint?

**SPL:**
```spl
index=botsv3 sourcetype="Perfmon:Process" process_cpu_used_percent=100
| table _time process_name, host
| sort _time
```

**Answer:** `chrome#5`

---

### Q210 (Question 11)
**Question:** What is the short hostname of the only Frothly endpoint to actually mine Monero cryptocurrency?

**Answer:** `BSTOLL-L`

---

### Q211 (Question 13)
**Question:** Using Splunk's event order functions, what is the first seen signature ID of the coin miner threat according to Frothly's Symantec Endpoint Protection (SEP) data?

**SPL:**
```spl
index=botsv3 sourcetype="symantec:ep:security:file"
| table _time, CIDS_Signature_ID
| sort _time
```

**Answer:** `30358`

---

### Q212 (Question 14)
**Question:** What is the name of the attack?

**SPL:**
```spl
index=botsv3 sourcetype="symantec:ep:security:file"
| table Event_Description
| dedup Event_Description
```

**Answer:** `JSCoinminer Download 8`

---

### Q213 (Question 14)
**Question:** According to Symantec's website, what is the severity of this specific coin miner threat?

**Answer:** `Medium`

---

### Q214 (Question 15)
**Question:** What is the short hostname of the only Frothly endpoint to show evidence of defeating the cryptocurrency threat?

**Answer:** `BTUN-L`

---

### Q215 (Question 12 / 19)
**Question:** How many cryptocurrency mining destinations are visited by Frothly endpoints? / What IAM user access key generates the most distinct errors when attempting to access IAM resources?

**SPL (IAM errors):**
```spl
index=botsv3 sourcetype=aws:cloudtrail eventSource="iam.amazonaws.com" errorCode!=success
| stats dc(errorMessage) by userIdentity.accessKeyID, user
```

**Answer (destinations):** `6`
**Answer (IAM key):** `AKIAJOGCDXJ5NW5PXUPA`

---

### Q216 (Question 20)
**Question:** Bud accidentally commits AWS access keys to an external code repository. Shortly after, he receives a notification from AWS that the account had been compromised. What is the support case ID that Amazon opens on his behalf?

**SPL:**
```spl
index=botsv3 sourcetype="stream:smtp" bstoll@froth.ly *aws* *case*
```

**Answer:** `5244329601`

---

### Q217 / Q220 (Question 21)
**Question:** AWS access keys consist of two parts: an access key ID and a secret access key. What is the secret access key of the key that was leaked to the external code repository?

**Answer:** `Bx8/gTsYC98T0oWiFhpmdROqhELPtXJSR9vFPNGk`

---

### Q218 / Q221 (Question 22)
**Question:** Using the leaked key, the adversary makes an unauthorized attempt to create a key for a specific resource. What is the name of that resource?

**SPL:**
```spl
index=botsv3 sourcetype=aws:cloudtrail userIdentity.accessKeyId=AKIAJOGCDXJ5NW5PXUPA eventName=CreateAccessKey
```

**Answer:** `nullweb_admin`

---

### Q219 / Q222 (Question 23)
**Question:** Using the leaked key, the adversary makes an unauthorized attempt to describe an account. What is the full user agent string of the application that originated the request?

**Answer:** `ElasticWolf/5.1.6`

---

### Q223 (Question 24)
**Question:** The adversary attempts to launch an Ubuntu cloud image as the compromised IAM user. What is the codename for that operating system version in the first attempt?

**Answer:** `Xenial Xerus`

---

### Q224 (Question 25)
**Question:** Frothly uses Amazon Route 53 for their DNS web service. What is the average length of the distinct third-level subdomains in the queries to brewertalk.com?

**Answer:** `8.10`

---

### Q217 (Question 18)
**Question:** What kind of Splunk visualization was in the first file attachment that Bud emails to Frothly employees to illustrate the coin miner issue?

**Answer:** `Column Chart`

---

---

## 300 Series - Phishing, Malware & Attack Chain

### Q300 (Question 27)
**Question:** What is the full user agent string that uploaded the malicious link file to OneDrive?

**SPL:**
```spl
index=botsv3 sourcetype="ms:o365:management" Workload=OneDrive SourceFileExtension=lnk Operation=FileUploaded
| table UserAgent
```

**Answer:** `Mozilla/5.0 (X11; U; Linux i686; ko-KP; rv: 19.1br) Gecko/20130508 Fedora/1.9.1-2.5.rs3.0 NaenaraBrowser/3.5b4`

---

### Q301 (Question 28/37)
**Question:** What was the name of the macro-enabled attachment identified as malware?

**Answer:** `Frothly-Brewery-Financial-Planning-FY2019-Draft.xlsm`

---

### Q302 (Question 29/38)
**Question:** According to Symantec's website, what is the discovery date of the malware identified in the macro-enabled file? / What is the name of the executable that was embedded in the malware?

**Answer (date):** `11/11/16`
**Answer (executable):** `HxTsr.exe`

---

### Q303 (Question 30)
**Question:** What is the password for the user that was successfully created by the user "root" on the on-premises Linux system?

**SPL:**
```spl
index=botsv3 sourcetype="osquery:results" "decorations.username"=root (*adduser* OR *useradd*)
```

**Answer:** `ilovedavidverve`

---

### Q304 (Question 31)
**Question:** What is the name of the user that was created after the endpoint was compromised?

**SPL:**
```spl
index=botsv3 source="WinEventLog:Security" EventCode=4720
```

**Answer:** `svcvnc`

---

### Q305 (Question 35)
**Question:** Based on the previous question, what groups was this user assigned to after the endpoint was compromised?

**Answer:** `Administrators,Users`

---

### Q306 (Question 32)
**Question:** What is the process ID of the process listening on a "leet" port?

**SPL:**
```spl
index=botsv3 host=hoth sourcetype="osquery:results" "columns.port"=1337
```

**Answer:** `14356`

---

### Q307 (Question 34)
**Question:** What is the MD5 value of the file downloaded to Fyodor's endpoint system and used to scan Frothly's network?

**SPL:**
```spl
index=botsv3 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" host="FYODOR-L" EventDescription="Process Create"
| table app, cmdline, hashes
```

**Answer:** `586ef56f4d8963dd546163ac31c865d7`

---

### Q308 / Q314 (Question 40)
**Question:** What port number did the adversary use to download their attack tools?

**SPL:**
```spl
index=botsv3 sourcetype="stream:http" host="FYODOR-L" http_method=GET dest_port=3333
| table uri_path
```

**Answer:** `3333`

---

### Q309 / Q316 (Question 42)
**Question:** Based on the information gathered for question 1, what file can be inferred to contain the attack tools?

**Answer:** `logos.png`

---

### Q310 / Q315 (Question 41)
**Question:** During the attack, two files are remotely streamed to the /tmp directory of the on-premises Linux server by the adversary. What are the names of these files?

**Answer:** `colonel,definitelydontinvestigatethisfile.sh`

---

### Q311 (Question 47)
**Question:** The Taedonggang adversary sent Grace Hoppy an email bragging about the successful exfiltration of customer data. How many Frothly customer emails were exposed or revealed?

**SPL:**
```spl
index=botsv3 sourcetype="stream:smtp" *hoppy*
```

**Answer:** `8`

---

### Q312 / Q322 (Question 48)
**Question:** What is the path of the URL being accessed by the command and control server?

**SPL:**
```spl
index=botsv3 source="WinEventLog:Microsoft-Windows-PowerShell/Operational" Message="*/*"
| rex field=Message "\$t\=[\'\"](?\<c2_uri\>[^\'\"]+)"
| table c2_uri
| dedup c2_uri
```

**Answer:** `/admin/get.php`

---

### Q313 / Q323 (Question 49)
**Question:** At least two Frothly endpoints contact the adversary's command and control infrastructure. What are their short hostnames?

**SPL:**
```spl
index=botsv3 DestinationIp=45.77.53.176 source="WinEventLog:Microsoft-Windows-Sysmon/Operational"
| stats count by host
```

**Answer:** `ABUNGST-L,FYODOR-L`

---

## Additional Questions (300 Series Extended)

### Q306 (Question 33)
**Question:** A search query originating from an external IP address of Frothly's mail server yields some interesting search terms. What is the search string?

**Answer:** `cromdale OR beer OR financial OR secret`

---

### Q309 (Question 36)
**Question:** At some point during the attack, a user's domain account is disabled. What is the email address of the user whose account gets disabled and what is the email address of the user who disabled their account?

**Answer:** `bgist@froth.ly,fyodor@froth.ly`

---

### Q312 (Question 39)
**Question:** How many unique IP addresses "used" the malicious link file that was sent?

**Answer:** `7`

---

### Q317 (Question 43)
**Question:** What is the first executable uploaded to the domain admin account's compromised endpoint system?

**Answer:** `hdoor.exe`

---

### Q318 (Question 44)
**Question:** From what country is a small brute force or password spray attack occurring against the Frothly web servers?

**Answer:** `Russia`

---

### Q319 (Question 45)
**Question:** The adversary created a BCC rule to forward Frothly's email to his personal account. What is the value of the "Name" parameter set to?

**Answer:** `SOX`

---

### Q320 (Question 46)
**Question:** What is the password for the user that was created on the compromised endpoint?

**Answer:** `Password123!`

---

### Q324 (Question 50)
**Question:** Who is Al Bungstein's cell phone provider/carrier?

**Answer:** `Verizon Wireless`

---

### Q325 (Question 51)
**Question:** Microsoft cloud services often have a delay or lag between "index time" and "event creation time". For the entire day, what is the max lag, in minutes, for the sourcetype: ms:aad:signin?

**Answer:** `51`

---

### Q326 (Question 52)
**Question:** According to Mallory's advertising research, how is beer meant to be enjoyed?

**Answer:** `responsibly`

---

### Q328 (Question 53)
**Question:** What text is displayed on line 2 of the file used to escalate tomcat8's permissions to root?

**Answer:** `* Ubuntu 16.04.4 kernel priv esc`

---

### Q329 (Question 54)
**Question:** One of the files uploaded by Taedonggang contains a word that is a much larger in font size than any other in the file. What is that word?

**Answer:** `Splunk`

---

### Q330 (Question 55)
**Question:** What Frothly VPN user generated the most traffic?

**Answer:** `mkraeusen`

---

### Q331 (Question 56)
**Question:** Using Splunk commands only, what is the upper fence (UF) value of the interquartile range (IQR) of the count of event code 4688 by Windows hosts over the entire day? Use a 1.5 multiplier.

**Answer:** `1368`

---

### Q332 (Question 57)
**Question:** What is the CVE of the vulnerability that escalated permissions on Linux host hoth?

**Answer:** `cve-2017-16995`

---

### Q333 (Question 58)
**Question:** What is the CVE of the initial compromise vector on hoth?

**Answer:** `cve-2017-9791`

---

## Topic Categories

### AWS & Cloud (Q200-Q224)
- IAM user enumeration
- MFA detection
- S3 bucket misconfigurations
- CloudTrail analysis
- EC2 instance launching
- Route 53 DNS analysis

### Cryptomining (Q209-Q214)
- CPU utilization analysis
- Symantec EP alerts
- JSCoinminer detection
- Monero mining

### Phishing & Malware (Q300-Q302, Q310)
- OneDrive malicious uploads
- Macro-enabled documents
- Email analysis (stream:smtp)

### Lateral Movement & Persistence (Q303-Q309)
- User creation (Linux/Windows)
- Group membership changes
- Account manipulation

### Command & Control (Q312-Q313, Q322-Q323)
- PowerShell analysis
- Beacon detection
- C2 infrastructure identification

### Data Exfiltration (Q311)
- Email-based exfiltration
- Pastebin evidence

### Linux Exploitation (Q328, Q332-Q333)
- Privilege escalation (CVE-2017-16995)
- Apache Struts exploit (CVE-2017-9791)
- tomcat8 compromise

---

## Key Data Sources

| Sourcetype | Primary Use Cases |
|------------|-------------------|
| `aws:cloudtrail` | IAM, S3, EC2 activity |
| `aws:s3:accesslogs` | S3 bucket access |
| `symantec:ep:security:file` | Endpoint security alerts |
| `ms:o365:management` | O365 file operations |
| `stream:smtp` | Email analysis |
| `osquery:results` | Linux/Windows process monitoring |
| `WinEventLog:Security` | Windows security events |
| `WinEventLog:Microsoft-Windows-Sysmon/Operational` | Process/network monitoring |
| `stream:http` | HTTP traffic analysis |
| `cisco:asa` | VPN/firewall logs |
| `linux_secure` | SSH authentication |

---

*Generated from writeups by Chris Long (clo.ng) and chan2git (GitHub)*
