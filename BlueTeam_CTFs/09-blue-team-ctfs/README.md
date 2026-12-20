# Project 9: Blue Team CTFs

Status: NOT YET RUN. These are instructions, not completed findings.

Two stages: a fully supplied local synthetic exercise, followed by one authorised beginner platform lab. Local preparation can be completed independently; the original TryHackMe/CyberDefenders project remains incomplete until you personally finish a permitted platform challenge.

## Before you begin

Read START-HERE.md and docs/LAB-SETUP.md. Take a clean snapshot. Keep secrets and raw evidence private. Record actual versions; vendor menus and installers may change.

## Step-by-step practical work

### 1. Prepare the local exercise

Run `python scripts/generate_fixtures.py` from the root, then inspect data/synthetic-auth.ndjson and data/synthetic-endpoint.ndjson. Read case-brief.md. Do the initial analysis yourself before running the helper detector.

### 2. Answer the investigation questions

Determine the first and last relevant timestamp, repeated-failure source, affected account, count of failures, time of the subsequent success and what endpoint event follows. Cite record event.id values and timestamps. Do not claim the same human or attacker caused both logs merely because times align.

### 3. Construct a timeline

Populate timeline.csv with raw observations and a separate interpretation field. Include the alternative explanation that the training user mistyped credentials and then performed ordinary administration. The source addresses are documentation ranges, so no geolocation or reputation lookup is appropriate.

### 4. Use the helper as a cross-check

Run `python scripts/triage_auth.py data/synthetic-auth.ndjson`. Compare your counts and window interpretation. Run the supplied unit tests. Include any difference between your hypothesis and the tool, and explain its five-minute threshold and success-correlation limit.

### 5. Choose and complete a real platform lab

Open TryHackMe or CyberDefenders and select an available beginner DEFENSIVE lab in log analysis, packet analysis or Windows event investigation. Check prerequisites, access cost and publication rules first. Do not select password cracking, cryptographic attacks or exploit development as part of this pack. Use only the platform-provided scope/environment and complete it yourself. Record title, URL, completion date and skills learned without publishing flags or solutions.

### 6. Publish a non-spoiler learning note

Create a private full investigation note, then a short public version describing the question, tool, method and lesson without challenge answers. Only include screenshots if the platform permits them. A public completion profile may be enough evidence where artefact publication is forbidden; record that limitation. Remove answer scratchpads from Git.

### 7. Set an accurate status

You may mark LOCAL EXERCISE COMPLETE after its checks pass. Mark PLATFORM LAB COMPLETE only after actually completing it. The entire Project 9 remains In progress until both stages have evidence. Never publish generated answers as your own solved challenge.

## Acceptance checklist

- [ ] Local case answered with event references and a timeline.
- [ ] Observation separated from compromise hypothesis.
- [ ] Positive and negative detector cases explained.
- [ ] One real permitted platform lab personally completed.
- [ ] Public note respects platform publication rules and contains no flags.

## Troubleshooting

Conflicting counts: define the time interval and inclusive/exclusive boundaries. No platform access: publish only the local case and retain platform status NOT YET RUN. Missing publication permission: omit restricted content rather than assuming it is allowed.

## After completing this project

1. Complete report.md, tests.csv, timeline.csv and evidence/index.md with actual observations.
2. Apply START-HERE.md Step 4 in full: review, sanitise, commit on a branch, preview, publish and shut down.
3. Update project.md and your landing-page status only when all acceptance checks pass.
4. Explain the following questions without reading a generated answer.

- What evidence would confirm or disprove your initial compromise hypothesis?
- What was the most important limitation of the local dataset?
- What did you personally learn in the external lab?

## CV wording — only after doing the work

Investigated a synthetic authentication case with an evidence-linked timeline and completed an authorised beginner blue-team lab, documenting methods without publishing restricted solutions.

## Official installation and usage references

- https://tryhackme.com/
- https://cyberdefenders.org/
