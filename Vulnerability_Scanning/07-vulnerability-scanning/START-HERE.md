# Start here: from prepared files to a defensible portfolio

## What is and is not complete

The pack supplies runbooks, harmless exercises, example configuration, Python tools, unit tests and report templates. It is not a set of completed deployments. You must install the tools locally, perform the steps, capture evidence and explain your decisions. Do not change NOT YET RUN to Completed until the project's acceptance checks pass.

## Step 1 — Protect the existing repository

1. Open your existing repository on GitHub and note its URL and default branch.
2. In GitHub Desktop choose File > Clone repository, select it, and clone locally. Alternatively run `git clone YOUR_REPOSITORY_URL` in a terminal after replacing the placeholder.
3. Create a new branch named `portfolio-lab-materials`.
4. Extract this pack into a separate folder. Compare its contents with your repository; copy in the new docs, scripts, tests and projects folders. Do not overwrite your old README, `_config.yml`, navigation, existing project.md files, evidence or site assets without comparing them.
5. Keep existing project URLs working: add a relative link from each existing project.md to its new runbook. Relative paths depend on your repository layout; use VS Code's link preview to verify them.
6. If you already have a .gitignore, merge these entries rather than replacing it. Raw captures and event exports are ignored deliberately.
7. Use the supplied README as a draft, not an instruction to replace a working GitHub Pages homepage. Your existing site configuration and banner are not modified by this pack.

## Step 2 — Prepare the workstation

1. Read docs/LAB-SETUP.md and choose one hypervisor.
2. Create and patch the base VMs; take a clean snapshot.
3. Install Python 3.10+ on your workstation. In VS Code use File > Open Folder on the repository root.
4. Open Terminal > New Terminal. Run `python --version` (on Linux use `python3` if needed).
5. Run `python -m unittest discover -s tests -v` and `python scripts/generate_fixtures.py`.
6. Read the script before each execution. Run Windows instructions only inside your disposable Windows VM, not the host.

## Step 3 — Work through one project at a time

1. Read its entire README, including the stop conditions.
2. Set its project.md to In progress and record the actual start date and versions in report.md.
3. Follow numbered steps. Expected results describe what to look for, not observations already made.
4. Keep raw evidence outside Git, preferably on encrypted local storage. Publish small, reviewed, sanitised excerpts and screenshots only.
5. Record a failed test and the troubleshooting decision if one occurs. Do not invent a failure to fill a section.
6. Complete report.md, timeline.csv, tests.csv and evidence/index.md with your own results.
7. Run the acceptance checklist and then the publishing steps below.

## Step 4 — After EACH project

1. Explain the goal and topology in your own words.
2. Add the exact versions, commands, timestamps and results you observed.
3. Add a configuration screenshot, a test screenshot and a result screenshot, with useful captions. For text-only tasks equivalent command output is acceptable.
4. Complete the findings section: separate observation, interpretation, confidence and limitation.
5. Review all files and images for secrets, personal details, machine identifiers, public IPs, browser tabs and challenge answers. A .gitignore is not a security review and does not untrack already committed files.
6. Fill the evidence index with each file's source and what it proves. Re-check that redaction has not changed the meaning.
7. Update project.md and the root README status only when the project-specific criteria pass.
8. In GitHub Desktop inspect EVERY changed file. Select only reviewed files; use a commit message such as `Document Wireshark HTTP analysis and evidence`.
9. Push the branch, open a pull request, review the rendered Markdown and merge after checking links and images. Do not delete the previous version of your work until the changes are verified.
10. Record a 60–90 second explanation or practise it aloud: goal, setup, test, finding, limitation, next improvement. A recording is optional; understanding is not.
11. Add a short CV bullet only after you have done the work. Use the project's conditional bullet, replacing general language with your actual result.
12. Shut down unused VMs and remove temporary network exceptions. Keep a recoverable clean snapshot.

## Step 5 — Employer-facing presentation

Publish a landing page with project status, strongest evidence and short summaries. Pin the repository only once at least one practical lab is genuinely documented. Three well-evidenced projects are preferable to ten unsupported completion labels. Do not list local training as production employment.

See docs/PUBLISHING.md for Git commands, docs/ROADMAP.md for sequencing, and VALIDATION.md for the precise scope of preparation testing.
