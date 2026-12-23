# 🛡️ Windows Brute-Force Detection Lab (Splunk)

**Vashu Kanwar** | December 2026

## 🎯 Goal
Collect Windows Security logs in a SIEM, detect repeated failed logons, raise an alert and investigate it.

**MITRE ATT&CK:** T1110.001, Password Guessing

## 🧰 Skills Demonstrated
`Splunk` `SPL` `Universal Forwarder` `Windows Event Logs` `Alert Tuning` `Incident Reporting` `MITRE ATT&CK` `Docker` `Ubuntu` `VirtualBox`

## 🏗️ Architecture

<img width="1600" height="700" alt="architecture" src="https://github.com/user-attachments/assets/c1964265-6ac4-49d9-a0e6-079e6c486645" />




```
Windows PC  -->  Universal Forwarder  -->  Port 9997  -->  Splunk Enterprise
(log source)                                               (Docker, Ubuntu 20.04, VirtualBox)
```

## ⚙️ Setup
Base setup follows [this video tutorial](https://youtu.be/IOipp69ialo). I used Ubuntu Desktop instead of Ubuntu Server.

**1. Run Splunk in Docker**
```bash
docker run -d --name splunk --restart unless-stopped \
  -p 8000:8000 -p 9997:9997 --env-file splunk.env \
  -v splunk-etc:/opt/splunk/etc -v splunk-var:/opt/splunk/var \
  splunk/splunk:latest
```
> `splunk.env` holds the license acceptance and admin password. It is not included in this repository.

IMAGE 01
<img width="1233" height="223" alt="01-splunk-container-healthy" src="https://github.com/user-attachments/assets/3a5bb0f8-aa87-4775-95cb-06e0f8f85473" />




**2. Configure Splunk:** create the `windows` index and enable receiving on port `9997`.

**3. Install the Universal Forwarder** on Windows with this `inputs.conf`:
```ini
[WinEventLog://Security]
index = windows
disabled = 0

[WinEventLog://System]
index = windows
disabled = 0
```

IMAGE 02
<img width="700" height="240" alt="02-forwarder-running" src="https://github.com/user-attachments/assets/3de4acfb-4f5b-4b21-be46-b079c001a52c" />




**4. Enable logon auditing**
```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

**5. Confirm logs are arriving**

IMAGE 03
<img width="2526" height="1436" alt="03-windows-logs-in-splunk" src="https://github.com/user-attachments/assets/fb385cdd-ba37-40a8-89e1-5b04c0fc9d17" />




## 💥 Attack Simulation
On my own PC, I created a temporary account (`labuser`), entered wrong passwords with `runas`, then the correct one.

IMAGE 04
<img width="2263" height="1138" alt="04-failed-then-successful-logons" src="https://github.com/user-attachments/assets/1f19a6d0-6c6b-4364-8fa6-aa38242ad99a" />




## 🔍 Detection Query
```spl
index=windows source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| eval account=mvindex(Account_Name,1)
| stats count(eval(EventCode=4625)) as failed count(eval(EventCode=4624)) as success by account host
| where failed>=5
| eval severity=if(success>0,"High","Medium")
```
- **Threshold of 5:** allows a few typing mistakes while catching repeated attempts.
- **Severity:** a success alongside the failures suggests the guess may have worked.
- **No fixed time buckets:** `bin span=5m` could split one burst and miss the threshold.

## 🚨 Alert Settings
| Setting | Value |
|---|---|
| Schedule | Every minute (`* * * * *`) 
| Time range | Last 5 minutes |
| Trigger | Results > 0, for each result |
| Throttle | By `account`, 10 minutes |
| Action | Add to Triggered Alerts (High) |

IMAGE 05
<img width="984" height="1312" alt="05-alert-settings" src="https://github.com/user-attachments/assets/e1f60fb4-c5f9-4044-a64b-35cf8a12df9d" />

IMAGE 06
<img width="1104" height="429" alt="06-alert-trigger-history" src="https://github.com/user-attachments/assets/224c6e26-dae4-4e9e-a7be-c618e19cd5c6" />

IMAGE 07
<img width="1108" height="520" alt="07-alert-result" src="https://github.com/user-attachments/assets/1a624846-9ec7-4bb5-9368-5038499d757e" />


## 📝 Incident Report
| Field | Detail |
|---|---|
| Alert | Windows Brute Force Detection |
| Severity | High |
| Triggered | 23 Dec 2026, 06:59 UTC (12:29 PM IST) |
| Account | `labuser` |
| Activity | 6 failed logons (4625), 1 successful logon (4624) |
| Verdict | True positive (authorized lab simulation) |
| Containment | None needed for a lab test |

**In production:** verify with the user, reset or disable the account, review activity after the logon and escalate to L2.

## ⚠️ Limitations and False Positives
- Forgotten passwords, old saved credentials or misconfigured scripts can trigger the alert.
- The query does not check that the success came after the failures.
- It does not group by source IP, so password spraying can be missed.

## 📚 What I Learned
- A new alert shows nothing if test events are older than its search window.
- Splunk showed times in UTC while my PC used IST.
- A 15-minute window with a 10-minute throttle could alert twice, so I used 5 minutes.

## 🚀 Next Improvements
- Check the order of failures and success.
- Add password-spraying detection by source IP.
