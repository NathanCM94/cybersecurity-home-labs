# Project 1: Virtual SOC

Status: NOT YET RUN. These are instructions, not completed findings.

Build a small Elastic-based analysis workflow on Ubuntu. The input is synthetic authentication telemetry, not evidence of an actual attack. A sequential Logstash-to-file workflow is included so you can demonstrate all three ELK components without guessing credential or TLS settings for direct ingestion.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Prepare the data

From the repository root run `python scripts/generate_fixtures.py`. Inspect `data/synthetic-auth.ndjson`. Its `synthetic:true` marker must remain intact. Record the event count and input source in your report.

### 2. Install Elasticsearch and Kibana

On your dedicated Ubuntu stack VM install Docker and Compose from the official instructions. Open the Elastic local-development quickstart in SOURCES.md. Download its start-local script to a file, inspect it, and run it using the current vendor instructions. Do not pipe an unreviewed script directly into a shell. This quickstart is development-only, not production hardening. Keep services local to the VM and do not forward them from your home router. Record the actual Elastic versions and generated credentials privately. Use a local browser or SSH tunnel for Kibana.

### 3. Prove basic ingestion before adding complexity

In Kibana locate the file-upload/import workflow (the menu name varies). Upload `data/synthetic-auth.ndjson`, select timestamp field `@timestamp` and create index `lab-auth-raw`. Keep `source.ip`, `event.action`, `user.name` and `synthetic` mapped to searchable fields; use keyword or IP mappings where appropriate. Set the time picker to include 2026-01-01 09:00–09:15 UTC. Confirm 15 input records are searchable; record the actual count.

### 4. Add Logstash processing

Download Logstash matching your Elastic Stack release from the official download page. Copy the supplied `configs/lab.conf` and fixture to that VM. Set environment variable `LAB_INPUT` to the ABSOLUTE fixture path. Run `bin/logstash --config.test_and_exit -f configs/lab.conf` from your extracted Logstash installation, adjusting the config path if needed. Then run `bin/logstash -f configs/lab.conf`. Output is NDJSON in `/tmp/lab-auth-normalised.ndjson`; check Logstash logs for configuration errors and wait for all 15 records, then stop with Ctrl+C. This pipeline reads once using `/dev/null` for sincedb; rerunning appends duplicates, so move the old output aside before repeating. The pipeline does not send data directly to Elasticsearch.

### 5. Index the processed data

Upload the Logstash output through Kibana into a SEPARATE index `lab-auth-normalised`. Confirm `lab_pipeline` equals `logstash-file-v1` and the count matches the input. A native Elasticsearch direct-upload path is acceptable as a simplified first stage, but do not claim Logstash use until you have run and evidenced this stage.

### 6. Investigate and visualise

Create a data view for the processed index. Search `event.action : "authentication_failure"`; compare with `event.action : "authentication_success"`. Build charts for event counts over time, failures by source IP, and actions by user. Compare 192.0.2.10 with 192.0.2.20. Run `python scripts/triage_auth.py data/synthetic-auth.ndjson` from your repository root and compare its offline output with the dashboard. The rule flags five failures in a five-minute window; it is a training threshold, not proof of compromise.

### 7. Run a negative test and write the case

Restrict your search to source 192.0.2.20: the offline detector should not alert for it. Explain why an authentication success after failures matters but is not conclusive. Capture a chart, query, Logstash stage evidence and one event with its synthetic marker. Record discrepancies rather than changing them to fit the expected result.

## Acceptance checklist

- [ ] The raw and normalised records are searchable and their counts reconciled.
- [ ] Logstash configuration was checked and actually executed before claiming ELK.
- [ ] Three charts and one explained search are evidenced.
- [ ] The positive and negative source are compared.
- [ ] Synthetic data and development-only security limits are disclosed.

## Troubleshooting

No results: expand the time picker to the fixture date. Duplicate records: check whether Logstash output was appended or data uploaded twice. Field search fails: inspect mapping and actual field names. Browser cannot connect: check the service inside the VM before changing any network bindings.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- What does each ELK component do in your workflow?
- How did you prove a missing event was not just hidden by the time picker?
- What false positives would the failure threshold produce?

## CV wording — only after doing the work

Built a lab Elastic workflow to process synthetic authentication logs with Logstash, create Kibana visualisations and investigate a documented failure threshold.

## Official installation and usage references

- https://www.elastic.co/docs/deploy-manage/deploy/self-managed/local-development-installation-quickstart
- https://www.elastic.co/downloads/logstash
