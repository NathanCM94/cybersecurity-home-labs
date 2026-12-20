# GitHub publishing and evidence review

## Before the first commit

- Use a new branch and compare against your existing project layout.
- Never upload .env, private keys, passwords, API keys, raw Windows logs, full disk images or unreviewed PCAPs.
- Check whether a raw file is already tracked: `git ls-files`. Ignoring a file does not remove it from history.
- If a secret has ever been committed, revoke/rotate it first and follow GitHub's sensitive-data-removal guidance. Deleting the visible file alone is insufficient.
- Third-party deployments belong outside the portfolio repository, or in the ignored vendor directory. Do not commit copied upstream repositories or deployment secrets.

## CLI route (alternative to GitHub Desktop)

Run from your cloned repository, replacing placeholders. Read the output before proceeding.

```sh
git switch -c portfolio-lab-materials
git status --short
git diff
# Add explicit reviewed files, for example:
git add projects/04-wireshark/README.md projects/04-wireshark/report.md
# Add individual sanitised screenshots only after checking them.
git diff --cached --stat
git diff --cached
git commit -m "Document Wireshark lab method and observed results"
git push -u origin portfolio-lab-materials
```

Open the pull request in GitHub and inspect the rendered files. Reuse an existing branch instead of attempting `switch -c` again if it already exists. Never use `git add .` until you understand every untracked file.

## Screenshot review

Crop unnecessary desktop/browser areas. Redact with opaque blocks, export a flattened image and reopen it to check. Caption the timestamp, machine role and test ID. Keep the unredacted original private. Do not edit an error into a success. For text evidence, preserve relevant timestamps and explain every redaction.

## Evidence index

For each published item record: filename, UTC capture time, source, test ID, what it proves, what it does not prove, and redactions. A screenshot of an installed dashboard is not proof of detection or incident response.

## Completion standard

Configuration + actual test + observed output + interpretation + limitation + own explanation. Update status only when all six exist. A hypothetical CV bullet must never be copied as an achievement before the work is done.
