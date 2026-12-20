# Project 2: Wazuh SIEM

Status: NOT YET RUN. These are instructions, not completed findings.

Monitor changes to a dedicated Linux training directory. Use real file-integrity events rather than inventing an incident. This runbook avoids version-specific custom-rule IDs and dashboard queries until you inspect the installed schema.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Deploy the server

Create a dedicated supported Linux VM. Check the Wazuh quickstart requirements and follow its current all-in-one installation instructions. Inspect the installer before running it and record its version. Keep generated credentials and installation archives out of Git. Log into the dashboard over the lab network.

### 2. Enrol one Linux endpoint

Use the dashboard agent-deployment workflow for the endpoint OS and the manager lab address. Run the generated command on your separate Ubuntu endpoint, not the server. Confirm the agent becomes active and record its hostname with a sanitised alias. Do not assume dashboard connectivity proves events are being collected.

### 3. Create a dedicated monitored path

On the endpoint run `sudo mkdir -p /opt/portfolio-lab` and create a baseline file with `echo baseline | sudo tee /opt/portfolio-lab/monitored.txt`. Back up `/var/ossec/etc/ossec.conf` privately. Inside the EXISTING `<syscheck>` element add the single line from configs/syscheck-fragment.xml. Do not replace the whole file or create conflicting duplicate syscheck blocks. Follow the FIM documentation for your exact release. Restart with `sudo systemctl restart wazuh-agent` and check `sudo systemctl status wazuh-agent`.

### 4. Establish a baseline

Wait for the initial integrity scan to finish; check `/var/ossec/logs/ossec.log` on the agent and dashboard health. Capture the working config excerpt without keys. Baseline creation is not automatically a change alert; document when the file became part of the monitored baseline.

### 5. Change, then remove a training file

Record UTC time with `date -u`. Run `echo changed | sudo tee /opt/portfolio-lab/monitored.txt`. Wait and find the corresponding FIM event. After collecting it, delete ONLY this training file with `sudo rm /opt/portfolio-lab/monitored.txt` and find the deletion event. Record path, event time, manager receipt time and actual rule identifiers. Do not infer detection latency from your watch alone.

### 6. Test scope and write triage notes

Create a harmless file outside the configured path, e.g. `/tmp/portfolio-outside.txt`. Check whether any event exists and explain that other default rules may monitor it independently. Do not claim global absence from one empty dashboard query. Document the directory change as an authorised lab action, not malicious tampering. Describe one possible tuning improvement without silently excluding the test directory.

### 7. Restore and publish

Restore the baseline file and wait for the recovery event if supported. Leave only the intended monitoring configuration, document retention, and shut down the stack. Publish a sanitised event excerpt and timeline, never the Wazuh agent key or password archive.

## Acceptance checklist

- [ ] Agent active and a real collected event shown.
- [ ] Initial baseline distinguished from subsequent change.
- [ ] A modification and deletion are evidenced.
- [ ] Actual paths, rule IDs and timestamps recorded.
- [ ] Scope limitation and one tuning decision explained.

## Troubleshooting

Active agent but no alert: check the exact monitored path, initial scan, agent logs and dashboard time range. Agent fails after config change: restore the private backup and validate XML placement. A UI label may differ across major releases; record the observed schema instead of copying an old query.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- What is the difference between agent health and event collection?
- How would you distinguish an authorised update from tampering?
- What does your negative test actually prove?

## CV wording — only after doing the work

Configured a Wazuh Linux agent for file-integrity monitoring and documented modification/deletion alerts, scope checks and incident-triage reasoning.

## Official installation and usage references

- https://documentation.wazuh.com/current/quickstart.html
- https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html
