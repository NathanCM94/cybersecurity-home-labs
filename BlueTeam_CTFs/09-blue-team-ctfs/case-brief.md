# Local case: repeated authentication failures

This is fictional training data. All timestamps, accounts, hostnames and addresses are invented. The record IDs are stable references for your report.

Question: Does the data justify escalating the lab-admin authentication sequence for review? Identify the sequence and propose a proportionate next evidence request. Do not decide that compromise is proven.

Inputs: data/synthetic-auth.ndjson and data/synthetic-endpoint.ndjson.

Tasks:
1. Establish scope and data provenance.
2. Count failures per source and per account.
3. Identify a source meeting five failures within five minutes.
4. Determine whether a success follows for that same source/account within ten minutes of the threshold-crossing event.
5. Relate the endpoint process record to the timeline without asserting a causal link the data cannot prove.
6. Compare another source as a negative control.
7. Write a 150–250 word triage note: observations, hypothesis, alternative explanation, confidence and next evidence needed.

Do not publish platform flags or copy a generated answer as your own investigation.
