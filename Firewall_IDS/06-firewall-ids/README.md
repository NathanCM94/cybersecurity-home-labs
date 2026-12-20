# Project 6: Firewall & IDS

Status: NOT YET RUN. These are instructions, not completed findings.

Two parts: pfSense enforces routing between isolated client/server networks; Suricata analyses a private capture of the allowed HTTP test offline. The sensor is not assumed to see traffic on unrelated switched VM ports. This is IDS detection, not inline IPS blocking.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Build a topology that cannot bypass the firewall

Use the two INTERNAL switches in docs/LAB-SETUP.md. Create pfSense with three NICs: WAN disconnected during tests, LAN on LAB-CLIENT at 10.77.10.1/24, OPT1 on LAB-SERVER at 10.77.20.1/24. During setup WAN may use temporary NAT for trusted updates only. Client 10.77.10.10/24 gateway .1; server 10.77.20.10/24 gateway .1. Disable other adapters on client/server. Manage through the client browser or firewall console; retain console access in case of lockout.

### 2. Create a harmless server

On the server prepare an empty training directory, add a file named lab-marker with harmless content, and run `python3 -m http.server 8000 --bind 10.77.20.10` from that directory. Verify locally with curl first. Do not serve your home folder.

### 3. Configure ordered firewall rules

On the pfSense LAN tab retain the explicit management access you need, then add a logged PASS rule: IPv4 TCP from 10.77.10.10 to 10.77.20.10 destination port 8000, description LAB_ALLOW_HTTP. Below it add a logged BLOCK rule from 10.77.10.10 to 10.77.20.10, description LAB_BLOCK_OTHER. Put both ABOVE any broad default allow rule. The relevant interface rules match on the client ingress/LAN interface. Save/apply and capture ordering. Do not change the home router.

### 4. Prove allowed versus blocked connections

On the server run a bounded tcpdump capture on its lab NIC using filter tcp port 8000; replace the NIC after checking `ip -br addr`. On the client run `curl --noproxy "*" --max-time 5 http://10.77.20.10:8000/lab-marker` (allowed). Then use `nc -vz -w 3 10.77.20.10 22` (blocked). A failed connection alone is not proof of firewall enforcement: record the matching pfSense block-log entry. Port 22 need not run a service, so absence of that log makes the block test inconclusive. Stop capture.

### 5. Demonstrate the blocked-HTTP state

Disable ONLY the lab HTTP pass rule so the more specific block takes effect. Clear only relevant existing test connection states or wait for them to expire; stateful connections may otherwise persist. Re-run a fresh curl and capture the block log. Re-enable the pass rule and prove a new connection succeeds. Never disable management access or all firewall rules to fix a problem.

### 6. Analyse the allowed capture with Suricata

Install Suricata on a separate Ubuntu analysis VM using vendor instructions or the supported package. Privately copy the capture and supplied configs/local.rules there. Run `sudo suricata -T -c /etc/suricata/suricata.yaml -S configs/local.rules` with an adjusted absolute rule path if needed. Create a new empty output directory and run `sudo suricata -r /PATH/TO/allowed-http.pcap -c /etc/suricata/suricata.yaml -S /PATH/TO/local.rules -l /PATH/TO/OUTPUT`. Inspect fast.log/eve.json for SID 9000001. `-S` loads this file exclusively for this offline test; it is not a full production rule set.

### 7. Run the IDS negative test

Capture a separate allowed request to `/` rather than `/lab-marker`. Process it into a DIFFERENT new output directory with the same rule and show that the marker alert is absent. A marker match proves your test signature sees this HTTP URI, not malware. Do not call Suricata an IPS or claim it blocked traffic in this workflow.

## Acceptance checklist

- [ ] Diagram shows two routed networks with no bypass.
- [ ] Allowed test succeeds and blocked test has matching pfSense logs.
- [ ] Rule ordering and established-state effects explained.
- [ ] Suricata syntax test and real offline positive alert captured.
- [ ] Separate negative capture evaluated with no marker alert.
- [ ] Firewall blocking and IDS alerting clearly separated.

## Troubleshooting

Both endpoints talk despite rules: check for shared switches, alternate NICs and broad rules above your block. Lost GUI: use console/snapshot, do not disable all filtering on a real network. No IDS alert: confirm capture includes the full HTTP flow and exact URI, not an HTTPS or failed connection.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- Why must the networks be different for this test?
- Why does an existing connection sometimes survive a rule change?
- What proves blocking, and what proves detection?

## CV wording — only after doing the work

Built an isolated pfSense routing lab, verified logged allow/block behaviour and tested a custom Suricata HTTP signature against controlled packet captures.

## Official installation and usage references

- https://docs.netgate.com/pfsense/en/latest/firewall/configure.html
- https://docs.netgate.com/pfsense/en/latest/firewall/fundamentals.html
- https://docs.suricata.io/en/latest/quickstart.html
