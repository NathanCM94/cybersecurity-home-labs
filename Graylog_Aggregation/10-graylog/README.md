# Project 10: Graylog Log Aggregation

Status: NOT YET RUN. These are instructions, not completed findings.

Use Graylog Open and syslog-ng to collect explicitly synthetic messages. The exercise proves collection and search/correlation, not detection of a real security incident. Dependency compatibility is handled through the current official deployment example, not an invented pinned stack.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Deploy the supported stack

Create a dedicated Linux stack VM and follow the current official Graylog Docker guide. Download the example Compose file and .env.example to a private deployment directory, review them and select Graylog Open rather than assuming Enterprise features. Use the guide-compatible MongoDB and Graylog Data Node versions. Set the required host memory-map setting, secrets and initial credentials per the guide. Keep the actual .env out of Git and complete the initial Data Node setup. Record actual versions/digests. Use a local-only UI binding or a restricted lab binding with an SSH tunnel.

### 2. Create a controlled syslog input

In Graylog create a Syslog TCP input named portfolio-lab on port 1514. If containerised, publish only the VM LAB-MGMT address, e.g. `192.168.56.10:1514:1514/tcp`, after replacing it with your actual VM lab IP. Do not expose the input on a public interface. If the input binds inside the container use 0.0.0.0 there, while controlling exposure at the host publishing layer. Allow TCP/1514 only from your lab endpoint. Lab syslog TCP is unencrypted; no real sensitive logs are used.

### 3. Configure syslog-ng on the endpoint

On the Ubuntu endpoint install syslog-ng from its supported OS packages; read any package conflict prompt rather than blindly replacing production logging. Review configs/portfolio.conf.example, replace LAB_GRAYLOG_IP with the actual lab VM address and place it in `/etc/syslog-ng/conf.d/portfolio.conf` inside this disposable VM. Ensure the main syslog-ng.conf includes that directory. Run `sudo syslog-ng --syntax-only`, restart the service and check status. This dedicated source listens on 127.0.0.1:5514/UDP and forwards only your explicit training messages to Graylog via TCP.

### 4. Send known training messages

On the endpoint run `logger --udp --server 127.0.0.1 --port 5514 --rfc3164 --tag portfolio-lab "LABTRAIN run=trial1 user=lab-admin outcome=failure"` five times, then send one identical-tag message with `outcome=success`. Use a new run value for repeats. Record send times. This produces labelled text, NOT actual OS login events. No password guessing occurs.

### 5. Search and correlate

Use the Graylog search bar for `"LABTRAIN" AND "run=trial1"` and select the correct recent time range. Confirm the observed count is six before drawing conclusions. Search separately for `"outcome=failure"` and `"outcome=success"`. Start with free-text searches; parsing into custom fields is an optional additional step that must be tested rather than assumed. Create a stream or saved search appropriate for your release, then a dashboard with message counts over time and the failure/success search results. Explain how the text links the messages by run and user but does not independently establish a security event.

### 6. Run a negative and a reliability check

Send a new tagged message containing `LABCONTROL run=control1 outcome=ok`. Verify it arrives in all messages but not the LABTRAIN-filtered view. Restart syslog-ng, send a uniquely named message and verify receipt. Do not claim TCP forwarding guarantees end-to-end durability or exactly-once delivery; buffering and loss were not stress-tested.

### 7. Record results and stop

Capture input state, syntax validation, six-event search, dashboard and negative-control evidence. Export only reviewed snippets; do not upload Graylog configuration with secrets or raw database volumes. Stop unused stacks, retaining volumes only as required for your next session.

## Acceptance checklist

- [ ] Actual supported Graylog stack and input running.
- [ ] syslog-ng syntax check and forwarding evidenced.
- [ ] Five failure-text messages plus one success-text message reconciled.
- [ ] Dashboard/saved search and negative control explained.
- [ ] Synthetic text distinguished from real authentication telemetry.

## Troubleshooting

No messages: verify logger destination 127.0.0.1:5514, syslog-ng listener, service logs, Graylog TCP input and published TCP port. Six sends but fewer receipts: inspect both hosts rather than changing counts in the report. UI unreachable: check local binding and tunnel. Never fix it by exposing every container port.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- Why does a received syslog message not prove a login actually happened?
- Where could messages be lost or duplicated?
- How is a text search different from structured field correlation?

## CV wording — only after doing the work

Configured syslog-ng forwarding to Graylog Open and built searches and dashboard views for labelled training events, verifying counts and negative controls.

## Official installation and usage references

- https://go2docs.graylog.org/current/downloading_and_installing_graylog/docker_installation.htm
