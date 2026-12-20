# Project 3: Windows Attack & Defence

Status: NOT YET RUN. These are instructions, not completed findings.

The attack-labelled project uses only harmless execution telemetry. It does not perform credential theft, persistence or exploitation. Learn what Sysmon records, then explain why a process name alone is not a detection of malicious activity.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Prepare the Windows VM

Patch and snapshot the disposable Windows VM. Record its build and current Defender/firewall state. Download Sysmon only from Microsoft Sysinternals and verify the publisher in file properties. Extract it to a lab tools directory.

### 2. Install minimal process logging

Copy configs/sysmon.xml into the same directory as Sysmon64.exe. Open an administrator PowerShell terminal there. Inspect the XML. Run `.\Sysmon64.exe -accepteula -i .\sysmon.xml`. If Sysmon is already installed, record its config first and use `-c` to update only the disposable lab VM. Do not remove an existing managed security configuration. Use `.\Sysmon64.exe -s` if your version reports a schema mismatch; adapt to its supported schema and record the change.

### 3. Generate harmless events

From a normal PowerShell terminal run `whoami.exe`, `hostname.exe` and `cmd.exe /c echo LAB_PROCESS_TEST`. Note UTC time before and after. Keep the supplied Generate-LabEvents.ps1 as a repeatable alternative. It runs only those three commands.

### 4. Inspect process creation

Open Event Viewer > Applications and Services Logs > Microsoft > Windows > Sysmon > Operational. Filter event ID 1. Find each process and inspect its image, command line, parent image, user, timestamp and process GUID. Compare the parent of cmd.exe with the parent of the child process in your own test; do not assume every utility is a child of cmd.exe.

### 5. Test a detection hypothesis

Search event XML for the exact marker LAB_PROCESS_TEST. Use this as a deliberate test rule: process creation with CommandLine containing the marker. It is NOT a malware signature. Run cmd.exe with a different harmless message and confirm it does not match that exact marker. The generic whoami process demonstrates how legitimate administration can resemble attacker discovery, not that an attack occurred.

### 6. Export reviewed evidence

Use scripts/Export-LabEvents.ps1 inside the VM to export recent event XML to its local private folder. Review raw XML privately; publish only three sanitised excerpts and screenshots, with parent-child relationships explained. Optionally connect this channel to Wazuh using its current log-collection guide; label that integration separately and prove receipt.

### 7. Restore the lab

Keep Sysmon installed if using it later, documenting the temporary broad process capture. Restore the clean snapshot when finished if preferred. Do not uninstall monitoring on your real PC.

## Acceptance checklist

- [ ] Three actual process events captured.
- [ ] Parent/child fields and process GUID interpreted.
- [ ] Marker positive test and different-message negative test recorded.
- [ ] At least one false-positive limitation described.
- [ ] No claim that harmless execution constitutes an attack.

## Troubleshooting

No events: check service state, channel selection, time range and config installation errors. An XML schema mismatch needs review against `-s`, not blind edits. Export contains usernames and command lines; sanitise before sharing.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- Why is whoami.exe not inherently malicious?
- How would you correlate a process across events?
- What additional context would increase your confidence?

## CV wording — only after doing the work

Instrumented a Windows VM with Sysmon and analysed process-creation telemetry, parent-child relationships and a harmless marker-based detection test.

## Official installation and usage references

- https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- https://documentation.wazuh.com/current/quickstart.html
