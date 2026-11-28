# Incident Report: Suspicious PowerShell Execution
<p align="center">
  <img src="SOC Home Lab Investigation Infographic.png" alt="SOC Home Lab - Suspicious PowerShell Investigation" width="100%">
</p>
> Home lab project. The activity was an **authorized, harmless simulation** that I ran and then investigated as a SOC analyst.
> User names, host names and IP addresses are redacted or cropped in the screenshots.

## 1. Summary

| Field | Value |
|---|---|
| Date | 28 November 2026 |
| Endpoint | Win10-Endpoint (Windows 10 VM) |
| SIEM | Wazuh |
| Telemetry | Sysmon v15.22, PowerShell Script Block Logging |
| Alert | Rule `92057`, level 12: PowerShell executed a Base64 encoded command |
| Verdict | **True Positive (Authorized Simulation)** |
| Severity | **High** |
| Escalation | **Yes** |

An encoded PowerShell command ran with `-ExecutionPolicy Bypass` at High integrity. It performed discovery, created a file, added a Run key for persistence and contained a download attempt.

## 2. Timeline (Cairo, UTC+2)

| Time | Event | Source |
|---|---|---|
| 16:45:48.435 | Encoded `powershell.exe` (PID 2408) created | Sysmon 1 (`utcTime` in alert) |
| 16:45:53 | Alert `92057` | Wazuh |
| 16:46:05 | Script block logged | PowerShell 4104 |
| 16:46:05.225 | `whoami.exe` (PID 3912) | Sysmon 1 |
| 16:46:05.699 | `HOSTNAME.EXE` (PID 3512) | Sysmon 1 |
| 16:46:11 | `soclab.txt` created | File system |

**Notes:**
- The alert appeared about 5 seconds after the process was created.
- The script block and child processes followed about 17 seconds after process creation. The cause of this delay was not investigated.

## 3. Investigation

### 3.1 Detection

![Wazuh alert](screenshots/06-alert.png)
![Alert details: command line](screenshots/07-alert-details-1.png)
![Alert details: integrity level and parent process](screenshots/07-alert-details-2.png)
![Alert details: user, time and event source](screenshots/07-alert-details-3.png)

### 3.2 Decoded command

![Decoded command](screenshots/08-decoded-command.png)

Script Block ID: `d08799e9-9b61-4d5f-9075-6288519e3f74`

```powershell
whoami
hostname
Get-LocalUser
"SOC lab" | Out-File "$env:TEMP\soclab.txt"
New-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "SOCLabUpdater" -Value "powershell.exe -File C:\Users\Public\soclab-missing.ps1" -PropertyType String -Force
try { Invoke-WebRequest -Uri "http://127.0.0.1/payload.ps1" -UseBasicParsing } catch {}
```

![Script block](screenshots/13-scriptblock.png)

### 3.3 Process tree

```
powershell.exe (PID 5664)  started with no arguments
└── powershell.exe (PID 2408)  -NoProfile -ExecutionPolicy Bypass -EncodedCommand ...
    ├── whoami.exe    (PID 3912)
    └── HOSTNAME.EXE  (PID 3512)
```

The parent process ran under the same user, which is consistent with the manual launch of the simulation.

The Wazuh search by parent process GUID returned no alerts for these child processes. Sysmon Event ID 1 showed them on the endpoint.

![No child process alerts in Wazuh](screenshots/09a-no-child-alerts.png)
![whoami.exe in Sysmon](screenshots/09-child-processes-whoami.png)
![HOSTNAME.EXE in Sysmon](screenshots/09-child-processes-hostname.png)

### 3.4 Persistence

The `SOCLabUpdater` value exists under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. The referenced script does not exist (`Test-Path` returned `False`), so no payload would run in the current state. A file placed at that path later would be launched at the user's logon.

![Persistence](screenshots/10-persistence.png)

### 3.5 File artifact

`%TEMP%\soclab.txt`, 20 bytes, created at 16:46:11.

![File](screenshots/11-file.png)

## 4. MITRE ATT&CK Mapping

| Technique | Name | Evidence |
|---|---|---|
| T1059.001 | PowerShell | Alert 92057, event 4104 |
| T1027.010 | Command Obfuscation | `-EncodedCommand` |
| T1033 | System Owner/User Discovery | `whoami` |
| T1082 | System Information Discovery | `hostname` |
| T1087.001 | Local Account Discovery | `Get-LocalUser` in event 4104 |
| T1547.001 | Registry Run Keys | Run key on endpoint |
| T1105 | Ingress Tool Transfer (attempted) | `Invoke-WebRequest` in event 4104. No evidence of a download |

## 5. Detection Gaps and Root Cause

- No matching Sysmon events (ID 3, 11, 13) were found for the file, the Run key or the localhost request.
- Over the last 24 hours, the query for IDs 3, 11 and 13 returned only ID 3.
- **Root cause for the file and registry gap:** `sysmon -c` showed `No rules installed`. Sysmon was installed without a configuration file, and network logging was enabled with `-n`.
- The missing localhost network event is unexplained. A likely reason is that nothing was listening on the port, but this was not verified.

![Sysmon events](screenshots/12-sysmon-events.png)
![Sysmon config](screenshots/12a-sysmon-config.png)

### Custom rule

I wrote rule `100200` for encoded PowerShell. It did not appear in the results; the built-in rule `92057` matched the event.

```xml
<group name="sysmon,powershell_lab,">
  <rule id="100200" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\(powershell|pwsh)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)\s-(e|ec|en|enc|encodedcommand)\s</field>
    <description>Suspicious PowerShell: encoded command executed</description>
    <mitre>
      <id>T1059.001</id>
      <id>T1027.010</id>
    </mitre>
  </rule>
</group>
```

## 6. Recommended Response

1. Isolate the endpoint from the network.
2. Preserve evidence (logs, registry value, file, VM snapshot).
3. Review the user account, since the command ran at High integrity.
4. After collection, remove the Run key and the file.

## 7. Recommended Improvements

- Apply a Sysmon configuration that records file creation and registry changes, then repeat the simulation and compare.
- Chain rule `100200` to `92057` using `<if_sid>92057</if_sid>` and test it.

## 8. Lessons Learned

- No alert does not mean no activity. The child processes were only visible in endpoint logs.
- Installing Sysmon is not enough. Its configuration decides what can be detected.
- Script Block Logging showed the decoded content of the command.

## Appendix: Lab Setup and Simulation

![Active agent](screenshots/01-agent-active.png)
![Script Block Logging enabled](screenshots/02-scriptblock-enabled.png)
![Time check before the simulation](screenshots/05a-start-time.png)
![Encoding the script](screenshots/05c-encoding.png)
![Execution](screenshots/05d-execution.png)
