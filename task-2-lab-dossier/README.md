# Authorised lab dossier

27 December 2026 · Abdelrahman Ahab

## Authorisation and legal scope

Only two systems may be tested: LAB-01 and LAB-02. Both run on the tester’s own computer, and no testing starts until the sign-off at the end of this dossier is complete.

| Engagement | Detail |
| --- | --- |
| Tester | Abdelrahman Ahab, intern ID RAB-2026-3A9055ADD7 |
| Programme | RabTech Academy, Cybersecurity & Ethical Hacking, BATCH-DEC-2026 |
| Permission to test | RabTech’s authorised lab asset inventory, which marks LAB-01 and LAB-02 as testing allowed |
| Permission to use the host computer | Written confirmation from its owner, given in the sign-off section |

### Out of scope

| Target or action | Rule |
| --- | --- |
| Home router, phones and every other device on the local network | Never scanned or tested |
| Any public IP address or website, including rabtechacademy.in and public demos of training apps | Never scanned or tested |
| University networks, accounts and systems | Never scanned or tested |
| The Windows host and any other virtual machine on it | Used to run tools, never a target |
| Denial of service | Prohibited by the inventory for LAB-01, and applied to LAB-02 as well |
| Persistence or outbound traffic on LAB-02 | Prohibited by the inventory |

### Legal limits

The tester works from Egypt, so Law No. 175 of 2018 on information technology crimes applies. The figures below come from [Andersen’s English translation](https://eg.andersen.com/wp-content/uploads/2025/06/Law-No.-175-of-2018-Concerning-Information-Technology-Crimes.pdf). The Arabic text is the binding version, and this table is a study summary, not legal advice.

| Article | Offence | Minimum prison term and fine range (either or both) | How this lab stays inside the law |
| --- | --- | --- | --- |
| 14 | Unlawful access to a restricted system | 1 year; EGP 50,000 to 100,000 | Only the two authorised systems are accessed |
| 15 | Going beyond the time or level of access granted | 6 months; EGP 30,000 to 50,000 | A fixed test window and a list of allowed techniques |
| 16 | Unlawful interception of traffic | 1 year; EGP 50,000 to 250,000 | Captures run only on the loopback and host-only adapters |
| 17 | Unlawful damage to data or systems | 2 years; EGP 100,000 to 500,000 | Only disposable lab copies are changed, then restored |
| 22 | Holding hacking tools with intent to commit an offence | 2 years; EGP 300,000 to 500,000 | Tools are used only for this documented training work |

RabTech’s [programme page](https://rabtechacademy.in/cyber-security-internship) also limits testing to authorised lab targets and names India’s IT Act, 2000.

## Lab build and isolation

The lab uses two deliberately vulnerable VirtualBox VMs on one Windows computer, at the exact addresses in RabTech’s inventory. A script, [`build-lab.ps1`](build-lab.ps1), builds both from the same Metasploitable 2 download and captures the evidence. The design keeps both VMs unreachable from the internet and the local network, and the checks below prove it.

### LAB-01: training web app

LAB-01 is Damn Vulnerable Web Application (DVWA), which is included in [Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/). It opens at http://127.0.0.1:8080/dvwa/. VirtualBox forwards only the web port, and only from the computer’s loopback address. The VM has the fixed address 10.0.2.15 and no gateway, and IPv6 is switched off inside it.

```powershell
VBoxManage modifyvm LAB-01 --nic1 nat --natpf1 "web,tcp,127.0.0.1,8080,10.0.2.15,80"
```

Isolation check, in PowerShell:

```powershell
netstat -ano | findstr :8080
```

Pass: the listening address is `127.0.0.1:8080`. Fail: it shows `0.0.0.0:8080`, which means other devices could connect.

### LAB-02: vulnerable VM

LAB-02 is the complete [Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2/) system on a host-only network.

1. Create a Linux VM and attach a copy of the supplied disk file.
2. Set Adapter 1 to **Host-only Adapter** and leave adapters 2 to 4 disabled.
3. Turn off shared folders, shared clipboard and drag and drop.
4. Log in and set the fixed address in `/etc/network/interfaces`, with no gateway line.
5. Restart the VM, run the checks below, then take a snapshot named `clean-baseline`.

```text
auto eth0
iface eth0 inet static
    address 192.168.56.20
    netmask 255.255.255.0
```

| Check | Command | Pass |
| --- | --- | --- |
| Correct address | `ifconfig eth0` inside the VM | 192.168.56.20 |
| No route out | `route -n` inside the VM | No line with destination 0.0.0.0 |
| Reachable from the tester | `ping 192.168.56.20` on Windows | Replies received |
| Not using Wi-Fi | Find-NetRoute -RemoteIPAddress 192.168.56.20 in PowerShell | IPAddress is 192.168.56.1 |

These checks are repeated at the start of every test session.

## Asset inventory

Two assets are authorised targets. Four supporting assets are listed because they need protection during testing.

### Authorised targets

| Asset | LAB-01 | LAB-02 |
| --- | --- | --- |
| Name in RabTech inventory | Local training web app | Deliberately vulnerable VM |
| Implementation | DVWA in a VirtualBox VM | Metasploitable 2 in VirtualBox |
| Owner in RabTech inventory | RabTech lab | RabTech lab |
| Operated by | Abdelrahman Ahab | Abdelrahman Ahab |
| Environment | Isolated localhost | Private host-only network |
| Address | http://127.0.0.1:8080 | 192.168.56.20 |
| Testing allowed | Yes | Yes |
| Excluded actions | No denial of service or third-party scanning | No persistence or outbound traffic |
| Evidence classification | Confidential training evidence | Confidential training evidence |

### Supporting assets, not targets

| ID | Asset | Purpose | Main protection |
| --- | --- | --- | --- |
| SUP-01 | Windows host computer | Runs both targets and all test tools | Firewall on, updates current |
| SUP-02 | Host-only network 192.168.56.0/24 | Connects the host to LAB-02 | No gateway, no bridged adapter |
| SUP-03 | Test tools: Nmap, Wireshark, Burp Suite Community | Produce the test results | Downloaded from official sites only |
| SUP-04 | Evidence folder | Holds raw screenshots, captures and logs | Local only, hashed, never published raw |

## Trust boundaries, identities and attack surface

Five trust boundaries matter. TB3 carries the most risk to real systems, because it is all that separates a deliberately broken VM from the host.

| Boundary | Between | Control |
| --- | --- | --- |
| TB1 | Internet or local network and the host | Windows Firewall; no lab port open to the network |
| TB2 | Host and LAB-01 | One port forwarded from 127.0.0.1 only; no gateway |
| TB3 | Host and LAB-02 | Host-only adapter, no gateway, no shared folders |
| TB4 | Web visitor and the LAB-01 operating system | The app’s own input checks, which are under test |
| TB5 | Raw evidence and the public submission | Redaction and review before publishing |

### Identities

| Identity | Where | Access |
| --- | --- | --- |
| Tester | Windows host | Runs tools, controls both targets |
| Anonymous visitor | LAB-01 | Login page only |
| Ordinary user | LAB-01 | Own account inside DVWA |
| Administrator | LAB-01 | Published default login; full control of the app |
| msfadmin | LAB-02 | Published default login with administrative rights |
| root and service accounts | LAB-02 | Full system or single-service control |
| RabTech reviewer | Public submission | Redacted evidence only |

### Data classes

| Class | Examples | Handling |
| --- | --- | --- |
| Public | Redacted dossier and reports | May be published |
| Lab data | Training records, published default logins | Stays in the lab; shown only when needed as proof |
| Confidential training evidence | Raw scans, captures and screenshots | Evidence folder only |
| Restricted | Personal files, real passwords, home network details | Must never appear in evidence |

### Likely attack surface

This list is expected from how the two products are designed. The Task 3 scan and Task 4 tests will confirm or correct it.

| Asset | Entry point | Why it matters |
| --- | --- | --- |
| LAB-01 | Login form | Password guessing, default login |
| LAB-01 | Name and guestbook forms | Cross-site scripting |
| LAB-01 | User ID lookup (SQL injection) and session cookies | Access to other users’ data |
| LAB-01 | File upload and ping pages | Running scripts or commands on the server |
| LAB-02 | FTP, SSH and Telnet | Default logins, clear-text passwords |
| LAB-02 | Web server and Tomcat | Outdated apps and default logins |
| LAB-02 | Samba and NFS shares | Open file access |
| LAB-02 | MySQL, PostgreSQL and VNC | Weak or missing passwords |

## Data-flow diagram

![Data-flow diagram of the lab: two targets and five trust boundaries. Testing stays inside one computer and only redacted evidence leaves.](images/data-flow-diagram.png)

The tester reaches each target over its own local connection. Raw evidence stays in the evidence folder, and only a redacted copy crosses TB5.

## STRIDE threat model

The two highest threats, both scoring 25, are default logins and outdated services on LAB-02. Every STRIDE category is covered for both targets.

Score = likelihood × impact, each rated 1 (low) to 5 (high) before any mitigation. Impact assumes the same weakness existed in a live system. The ratings are the tester’s judgement and will be reviewed after Tasks 3 and 4.

### Threat register

| ID | STRIDE category | Asset | Threat | L | I | Score |
| --- | --- | --- | --- | --- | --- | --- |
| T01 | Spoofing | LAB-01 | Attacker logs in as another user by guessing the password or reading it through SQL injection | 5 | 4 | 20 |
| T02 | Tampering | LAB-01 | User changes another user’s password by sending a forged request | 4 | 3 | 12 |
| T03 | Repudiation | LAB-01 | User denies an action because the app keeps no reliable record of who did it | 3 | 3 | 9 |
| T04 | Information disclosure | LAB-01 | Injected script steals a session token from another user’s browser | 4 | 4 | 16 |
| T05 | Denial of service | LAB-01 | Repeated or oversized requests make the app stop responding | 2 | 2 | 4 |
| T06 | Elevation of privilege | LAB-01 | Web user runs operating system commands through the ping page or an uploaded script | 4 | 5 | 20 |
| T07 | Spoofing | LAB-02 | Attacker logs in with the published default username and password | 5 | 5 | 25 |
| T08 | Tampering | LAB-02 | Files are changed through open Samba or NFS shares | 4 | 4 | 16 |
| T09 | Repudiation | LAB-02 | Attacker with root access deletes the local logs | 4 | 3 | 12 |
| T10 | Information disclosure | LAB-02 | Passwords are read from Telnet or FTP traffic | 5 | 4 | 20 |
| T11 | Denial of service | LAB-02 | An aggressive scan or exploit crashes a service | 3 | 2 | 6 |
| T12 | Elevation of privilege | LAB-02 | Known exploit against an outdated service gives root access | 5 | 5 | 25 |
| T13 | Elevation of privilege | SUP-01 | Attacker on LAB-02 crosses into the host or home network | 2 | 5 | 10 |
| T14 | Information disclosure | SUP-04 | A published screenshot reveals personal data or a real password | 3 | 4 | 12 |
| T15 | Tampering | SUP-04 | Evidence is changed after capture, so findings cannot be trusted | 2 | 4 | 8 |
| T16 | Tampering | SUP-01 | A modified VM or tool download infects the host | 2 | 5 | 10 |

### Abuse cases

| ID | Abuse case | Threats | What should stop it |
| --- | --- | --- | --- |
| A1 | An attacker reads the user table through SQL injection, cracks a password, logs in as administrator and runs system commands | T01, T06 | Parameterised queries, strong password hashing and server-side input checks |
| A2 | An attacker plants a guestbook script that runs in another user’s browser and takes their session | T04 | Output encoding and protected cookies |
| A3 | Someone on the same network uses a default login, gains root and wipes the logs | T07, T09, T12 | Unique passwords, patching and off-host logs |
| A4 | An attacker controlling LAB-02 looks for a path to the host and home network | T13 | Host-only network, no gateway, no shared folders |
| A5 | A reader of the public report finds a real name, path or password in a screenshot | T14 | Redaction and a second check before publishing |

### Ranked mitigations

The list is ranked by the highest threat score each mitigation addresses. Lab controls apply from the first test, whatever their rank. System fixes are recommendations only, because the targets have to stay vulnerable for Tasks 3 and 4.

| Rank | Mitigation | Threats | Top score | Type |
| --- | --- | --- | --- | --- |
| 1 | Patch or remove outdated services and run the rest with least privilege | T12 | 25 | System fix |
| 2 | Replace default logins, disable Telnet and FTP, use SSH keys | T07, T10 | 25 | System fix |
| 3 | Use parameterised queries, login rate limits and multi-factor login | T01 | 20 | System fix |
| 4 | Check all input on the server, limit upload types and add anti-forgery tokens | T06, T02 | 20 | System fix |
| 5 | Encode output, set a content security policy and HttpOnly cookies | T04 | 16 | System fix |
| 6 | Require a login on file shares and limit write access | T08 | 16 | System fix |
| 7 | Send logs with user, time and action to a separate system | T09, T03 | 12 | System fix |
| 8 | Redact and re-check every item before publishing | T14 | 12 | Lab control |
| 9 | Keep LAB-02 host-only, with no gateway or shared folders | T13 | 10 | Lab control |
| 10 | Download from official sources and record the file hash | T16 | 10 | Lab control |
| 11 | Record a SHA-256 hash of each evidence file at capture | T15 | 8 | Lab control |
| 12 | Use slow scan settings and keep a clean snapshot | T11, T05 | 6 | Lab control |

## Rules of engagement

Testing is limited to two addresses, one tester and a fixed window, and it stops at the first sign of traffic leaving the lab. This section is based on the template in [NIST SP 800-115, Appendix B](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf), because RabTech’s own template link returned its homepage on 27 December 2026.

### People and test window

| Item | Rule |
| --- | --- |
| Tester and person responsible | Abdelrahman Ahab |
| Escalation contact | RabTech Academy, info@rabtechacademy.in |
| First day | 28 December 2026, or the sign-off date if later |
| Last day | 26 January 2027 |
| Daily hours | 10:00 to 22:00 Cairo time (UTC+2) |
| Supervision | The tester stays at the computer while any scan or test is running |
| Outside the window | Both targets are switched off |

### Allowed and prohibited techniques

| Allowed on LAB-01 and LAB-02 only | Prohibited everywhere |
| --- | --- |
| Port and service scans of one named address at a time | Scanning address ranges, the host or any other device |
| Wireshark captures on the loopback and host-only adapters | Captures on Wi-Fi or Ethernet adapters |
| SQL injection, cross-site scripting and login tests on LAB-01 | Denial of service or load testing |
| The minimum exploit step needed to prove a finding | Persistence, backdoors or new accounts on LAB-02 |
| Reading lab data as proof | Any outbound connection from either VM |
| Restoring targets to a clean state | Using a real password anywhere in the lab |

### Before each session

1. Confirm the time is inside the test window.
2. Repeat the isolation checks for both targets.
3. Check the target address in the command against the asset inventory before running it.
4. Write the start time, target, tool and purpose in the test log.

### Evidence handling

- **Capture:** save each item as asset, date and number, for example `LAB-02_2026-12-28_01.png`.
- **Integrity:** record a SHA-256 hash with `Get-FileHash` on the day of capture.
- **Storage:** keep raw evidence in one local folder, outside any cloud-synced location.
- **Publishing:** RabTech’s inventory classes evidence as confidential, but tasks are submitted as public links. Only redacted copies are published, with the Windows username, file paths, home network details and personal data removed.
- **Disposal:** delete raw evidence 30 days after the internship ends on 26 January 2027.

### Stop conditions

Testing stops immediately if any of these happens:

- Traffic is sent to any address other than 127.0.0.1:8080 or 192.168.56.20.
- LAB-01 listens on any address other than 127.0.0.1.
- Either VM gains a default gateway or a second network adapter.
- A target crashes, or the host becomes slow or unstable.
- Real personal data, a real password or someone else’s system appears.
- RabTech or the owner of the host computer withdraws permission.

**Safe stop:** close the test tool, power off LAB-01 and LAB-02, then save the test log.

### Escalation

| Level | Trigger | Action | Deadline |
| --- | --- | --- | --- |
| 1 | A lab target crashes or behaves unexpectedly | Safe stop, log it, restore the clean state | Before the next test |
| 2 | Isolation fails or the host is affected | Safe stop, disconnect the host from the network, email RabTech | Same day |
| 3 | A system outside the lab is touched | Stop all testing, keep the logs unchanged, email RabTech and tell the system owner | Immediately |

After level 1 or 2, testing resumes only when the cause is written in the log and all isolation checks pass again. After level 3, it resumes only with written agreement from RabTech.

### Reporting

Tasks 3 to 5 each produce a redacted evidence report. Task 6 combines the findings, severity and fixes into the final penetration testing report.

## Lab evidence and sign-off

All eight evidence items were captured on 27 December 2026. Testing is still not authorised until both signatures are dated.

### Lab evidence

| ID | Evidence | What it proves | Status |
| --- | --- | --- | --- |
| E-01 | Hash of the Metasploitable 2 download, from `Get-FileHash` | Exact disk image used for both VMs | Redacted |
| E-02 | DVWA login page served from http://127.0.0.1:8080 | LAB-01 runs at the authorised address | Redacted |
| E-03 | `netstat` output for port 8080 | LAB-01 is not open to the network | Redacted |
| E-04 | VirtualBox network settings for both VMs | LAB-01 forwards one local port; LAB-02 is host-only | Redacted |
| E-05 | `ifconfig eth0` on LAB-02 | LAB-02 uses 192.168.56.20 | Redacted |
| E-06 | `route -n` on both VMs | Neither VM has a route out | Redacted |
| E-07 | `ping 192.168.56.20` from Windows | The tester can reach LAB-02 | Redacted |
| E-08 | VirtualBox snapshot list | A `clean-baseline` snapshot exists | Redacted |

### Evidence results

Both VMs passed every isolation check. The items were captured between 18:55 and 19:01 Cairo time, and their SHA-256 hashes were verified after the run. The full files and [hashes](evidence/SHA256.txt) are in the [evidence folder](evidence).

**E-01, source image.** The MD5 matches the SourceForge value reported by [HackerDNA](https://hackerdna.com/es/blog/metasploitable-2).

```text
File:       metasploitable-linux-2.0.0.zip
MD5:        abb0a95bd4422397ed235a7284e2ed7f
SHA-256:    2ae8788e95273eee87bd379a250d86ec52f286fa7fe84773a3a8f6524085a1ff
VirtualBox: 7.2.4r170995
```

**E-02, LAB-01 web app.** The DVWA login page loads at the authorised address.

```text
GET http://127.0.0.1:8080/dvwa/login.php
Status: 200
Title:  Damn Vulnerable Web App (DVWA) - Login
Server: Apache/2.2.8 (Ubuntu) DAV/2
```

![DVWA login page loaded from LAB-01](evidence/E-02_LAB-01_web.png)

**E-03, LAB-01 listening address.** Only this computer can connect.

```text
TCP    127.0.0.1:8080    0.0.0.0:0    LISTENING
```

**E-04, network settings.** Extract from `VBoxManage showvminfo`.

```text
LAB-01
NIC 1: Attachment: NAT
NIC 1 Rule(0): name = web, protocol = tcp, host ip = 127.0.0.1, host port = 8080,
               guest ip = 10.0.2.15, guest port = 80
NIC 2 to 8: disabled
Clipboard: disabled   Drag and drop: disabled   Shared folders: none

LAB-02
NIC 1: Attachment: Host-only Interface 'VirtualBox Host-Only Ethernet Adapter #2'
NIC 2 to 8: disabled
Clipboard: disabled   Drag and drop: disabled   Shared folders: none
```

**E-05 and E-06, LAB-02 address and routes.** The address is 192.168.56.20. The only IPv4 route is the lab network itself, and the IPv6 table has no gateway.

![LAB-02 console showing address 192.168.56.20 and one local IPv4 route](evidence/E-05_E-06_LAB-02_network.png)

![LAB-02 console showing an IPv6 routing table with no gateway](evidence/E-05_E-06_LAB-02_network_ipv6.png)

**E-06, LAB-01 routes.** The only IPv4 route is the VM’s own network, and IPv6 is not configured.

![LAB-01 console showing address 10.0.2.15 and one local IPv4 route](evidence/E-06_LAB-01_network.png)

![LAB-01 console showing that IPv6 is not configured](evidence/E-06_LAB-01_network_ipv6.png)

**E-07, LAB-02 reachable from the tester.**

```text
Pinging 192.168.56.20 with 32 bytes of data:
Packets: Sent = 4, Received = 4, Lost = 0 (0% loss)
```

**E-08, clean snapshots.** LAB-01 and LAB-02 each have a snapshot named `clean-baseline`.

### Set-up issue, resolved

During the first build on 27 December, VirtualBox gave the host-only network the address 192.168.131.1 instead of 192.168.56.1. Connection checks (pings) meant for LAB-02 therefore went out over Wi-Fi. No scan or security test was run. The address was corrected, and the build script now stops unless Windows reaches 192.168.56.20 through the host-only adapter.

### Sign-off

| Role | Name | Confirms | Signature and date |
| --- | --- | --- | --- |
| Tester | Abdelrahman Ahab | I have read this dossier and will test only LAB-01 and LAB-02 under these rules | Abdelrahman Ahab, 27 December 2026 |
| Owner of the host computer | Abdelrahman Ahab | I own this computer and allow the lab and tests described here to run on it | Abdelrahman Ahab, 27 December 2026 |
