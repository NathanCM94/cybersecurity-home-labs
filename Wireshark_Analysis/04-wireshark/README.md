# Project 4: Wireshark Traffic Analysis

Status: NOT YET RUN. These are instructions, not completed findings.

Capture traffic to an HTTP server you run yourself. No third-party browsing, household traffic or public capture is needed. The static server serves only an empty training directory.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Prepare tools

On an Ubuntu lab VM run `sudo apt update` then `sudo apt install wireshark tcpdump curl python3`. Use the GUI capture privilege instructions if asked. Do not run the full Wireshark GUI as root.

### 2. Start a local HTTP server

Open terminal A. Run `mkdir -p /tmp/portfolio-http`, `cd /tmp/portfolio-http`, `printf "LAB HTTP OK\n" > index.html`, then `python3 -m http.server 8000 --bind 127.0.0.1`. Keep it running. Only this training directory is served.

### 3. Start a bounded capture

Open terminal B. Create a private evidence directory outside Git. Run `sudo tcpdump -i lo -nn -s 0 -w /tmp/portfolio-http.pcap "tcp port 8000"`. This captures loopback HTTP only. Keep it running; stop soon after the next step. Do not capture on your household Wi-Fi.

### 4. Generate a known positive and negative result

Open terminal C. Run `curl --noproxy "*" -i http://127.0.0.1:8000/` and `curl --noproxy "*" -i http://127.0.0.1:8000/missing-lab-page`. Expect 200 and 404 respectively. Stop tcpdump with Ctrl+C in terminal B and record its packet statistics. The 404 is a known missing page, not an attack.

### 5. Analyse in Wireshark

Open the private capture. Try filters in filters.txt. Inspect the TCP handshake, GET URI, status code and content. Right-click a relevant packet > Follow > TCP Stream. Loopback offloading and segmentation can affect apparent checksums and packet counts; do not assert packet corruption from a checksum warning alone.

### 6. Build an evidence table

For each request record frame numbers, source/destination, TCP ports, request path, response code and interpretation. Explain that loopback uses the same address for both ends but different ports. Explain that HTTP is readable in this deliberately unencrypted lab; this is not decryption of HTTPS.

### 7. Clean up and publish

Stop the server with Ctrl+C. Keep the raw PCAP private. Publish screenshots or a reviewed packet summary only; include both the expected 200 and expected 404 and the capture filter. Complete the common publication checklist.

## Acceptance checklist

- [ ] Actual capture filter and capture scope documented.
- [ ] Handshake and HTTP request/response linked by frame numbers.
- [ ] 200 and 404 correctly distinguished.
- [ ] One readable TCP stream explained.
- [ ] No unrelated traffic or unreviewed raw PCAP published.

## Troubleshooting

No packets: ensure capture is on lo and curl uses 127.0.0.1, not a proxy or IPv6 hostname. Port in use: choose a different unused port consistently in server, curl and filter. Permission denied: use tcpdump with sudo; do not relax capture permissions indiscriminately.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- How is a capture filter different from a display filter?
- Why do both ends use the same IP in this exercise?
- What would you lose if the application used HTTPS?

## CV wording — only after doing the work

Captured and analysed controlled HTTP traffic with tcpdump and Wireshark, linking TCP streams to successful and missing-page responses.

## Official installation and usage references

- https://www.wireshark.org/docs/wsug_html_chunked/ChapterWork.html
