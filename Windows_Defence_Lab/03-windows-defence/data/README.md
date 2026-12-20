# Synthetic fixture provenance

All fixture values are locally authored training examples. They contain no real captured user activity, malware, credentials or confirmed threat indicators. Dates are arbitrary training dates, not the preparation or deployment date. Keep the synthetic markers when using them in dashboards.

Run `python scripts/generate_fixtures.py` to reproduce the NDJSON and IOC CSV inputs. The benign static-triage sample is plain text supplied separately. Do not execute it. The detector threshold is deliberately simplistic and detects patterns, not attacks.

The IP ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 and the .invalid namespace are used for illustrative training values. The IOC checker supports a deliberately narrow ASCII domain / HTTP(S) URL subset; it is not a full STIX, IDN, URL or MISP schema validator.
