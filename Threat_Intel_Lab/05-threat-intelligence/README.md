# Project 5: Threat Intelligence

Status: NOT YET RUN. These are instructions, not completed findings.

Use MISP, one of the alternatives in your original project, to curate fictional observables and demonstrate context, provenance and confidence. These indicators must never be used for blocking or reported as malicious. The lightweight CSV work is preparation, not a completed MISP deployment.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Review the fictional input

Inspect data/training-iocs.csv. All entries use documentation IP ranges or .invalid names. Run `python scripts/check_iocs.py data/training-iocs.csv` from the repository root. Read its output: valid syntax is NOT proof an address is malicious or safe.

### 2. Create a source and assessment table

In report.md record source = locally authored synthetic training fixture; collection time = your actual run time; threat confidence = not applicable; verdict = training only. Explain the distinction between an observable, an indicator with context, and a confirmed malicious finding. Do not invent a campaign attribution.

### 3. Deploy an isolated MISP instance

Use the official MISP downloads page to select a currently supported VM or installation method. Check its current resource requirements. Deploy in a dedicated VM using its documented instructions and record exact versions. Use NAT only for trusted setup/updates, remove it for training, change initial credentials and restrict access to the lab. Keep the deployment and secrets outside this portfolio. If you only complete the CSV stage, leave the MISP stage NOT YET RUN.

### 4. Create a local event

In MISP create an event with an explicit title such as SYNTHETIC TRAINING — DO NOT DISTRIBUTE. Set distribution to Your organisation only, analysis to the appropriate local training state, and a non-alarmist threat level. Add an event comment explaining that no real threat is asserted. Do not publish, sync or share the event.

### 5. Add three observables

Add the fixture domain using the domain attribute type, the IPv4 value using ip-dst, and the URL using url. Set `to_ids` FALSE for every training attribute and include a comment that they are synthetic. Apply an existing training tag only if appropriate in your instance; do not invent a standard taxonomy label. Capture type, distribution, comment and to_ids in your evidence.

### 6. Test quality and export privately

Try importing a duplicate training value and record whether MISP deduplicates or warns in your actual workflow. Use the invalid value cases in tests/test_tools.py offline rather than polluting the event. Export the event privately, remove internal organisation metadata and identifiers from any public excerpt, and publish a reviewed screenshot plus your assessment table. No synchronisation or feed publishing is required.

### 7. Connect intelligence to defensive reasoning

Write an enrichment note: a match on a training IP is not a security incident; context and source quality are required. Describe expiry/review dates and how a stale benign match could cause a false positive. Keep every training attribute to_ids=false.

## Acceptance checklist

- [ ] Offline validation run and limitations explained.
- [ ] MISP deployment and a real local event evidenced before completion.
- [ ] Three typed attributes include provenance and training-only comments.
- [ ] Distribution local and all training to_ids flags false.
- [ ] Duplicate handling and an expiry/review decision documented.

## Troubleshooting

Cannot log in: use the deployment-specific first-login steps; never assume a password from a blog. Import fields differ: manually enter three values and record types. Resource pressure: shut down other stacks rather than substituting an unverified hosted service with personal data.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- Why does a syntactically valid IOC not establish a threat?
- What does the to_ids flag imply for downstream use?
- How would you assess source reliability without inventing confidence?

## CV wording — only after doing the work

Created a locally scoped MISP training event and assessed synthetic observables for provenance, syntax, distribution controls and false-positive risk.

## Official installation and usage references

- https://www.misp-project.org/download/
