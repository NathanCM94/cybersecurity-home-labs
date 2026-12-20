# Shared lab setup

## Scope and stop conditions

Work only on VMs you own or explicitly have permission to assess. Do not scan college, employer, neighbour, home-router or public networks. Stop if a target IP is not clearly the intended VM. No credential attacks, exploits, live malware or cryptographic attacks are part of these labs.

## Host and resource planning

Planning estimates, NOT vendor minimums: allow 2–4 GB RAM and 25–40 GB disk for a small Ubuntu endpoint, 4–6 GB and 64 GB disk for a Windows VM, and 8–12 GB with 80–120 GB disk for a heavier security-server VM. MISP and scanner/feed stacks can need more. Check the current vendor requirements and your host's free capacity. Do not run every stack at once. Leave several GB free for the host and stop when it starts swapping heavily. Use one security stack at a time; log retention can fill disks quickly.

## Create a base Ubuntu VM

1. Download a supported Ubuntu Server LTS ISO from Ubuntu. Verify the download using the vendor's instructions.
2. Create an Ubuntu 64-bit VM in VirtualBox, VMware or Hyper-V. Choose one supported hypervisor and follow its vendor installation guide; networking labels differ.
3. Temporarily attach NAT for trusted updates; do not use bridged mode. Install the OS, use a unique lab password and install OpenSSH only if needed.
4. Run `sudo apt update` and `sudo apt upgrade`. Reboot if required. Record `cat /etc/os-release` and `uname -r`.
5. For projects using containers, install Docker Engine and Compose using the official Ubuntu instructions in SOURCES.md. Check `docker --version` and `docker compose version`. Docker-group membership is effectively root-level access; prefer sudo if you do not need that membership.
6. Shut down and create snapshot `clean-patched`. Clone it for each incompatible security stack rather than installing everything together.

## Ordinary endpoint/SIEM projects

Create a host-only virtual network named LAB-MGMT, with no route to your home LAN. Example addresses: host .1, Ubuntu endpoint .20, Windows endpoint .30, security server .10 in 192.168.56.0/24. These are illustrative, not facts about your machine. Check for conflicts first. Use the hypervisor console to configure addressing if you are not confident with OS network tools. You may instead use host-only DHCP and record the leases. Re-check IPs after reboot.

Temporary NAT for updates is permitted only during setup. Remove/disconnect it for the tests. Host-only permits contact with the host and is NOT strong containment for malware. For Project 8 use no network adapter. No live malware is used anywhere.

## Firewall project: separate routed topology

Do not reuse the single shared management subnet. Create TWO internal virtual switches: LAB-CLIENT 10.77.10.0/24 and LAB-SERVER 10.77.20.0/24. pfSense has .1 on each; client is 10.77.10.10/24 with gateway 10.77.10.1; server is 10.77.20.10/24 with gateway 10.77.20.1. No alternate adapters or routes may bypass pfSense. See Project 6 for interface roles and rule placement. Internal switches have no direct host access; use VM consoles.

## Windows VM

Use a properly licensed Windows image or an official evaluation image under its terms. Install in a disposable VM, update through temporary NAT, retain Defender and the firewall, then snapshot. Record edition and build. Never use your personal host as the target of logging/configuration experiments.

## Reach local-only web interfaces safely

If a stack binds its UI to 127.0.0.1 inside a Linux VM, open it in a browser inside that VM or use an SSH local forward from the host, e.g. `ssh -L 5601:127.0.0.1:5601 LABUSER@LAB_VM_IP`. Keep the terminal open, then browse localhost:5601 on the host. Replace both placeholders. Do not solve access problems by exposing the UI to the internet or disabling authentication.

## Evidence hygiene

Use UTC timestamps. A private IP is not a password; retaining a fictional or approved lab IP can make a diagram clearer. Remove personal usernames, real hostnames, public addresses, tokens, cookies and credentials. Do not blindly rewrite packet files: keep originals private and publish reviewed extracts instead. Read docs/PUBLISHING.md before committing anything.
