# Preparation validation scope

The preparation environment executed the 21 Python unit tests in tests/test_tools.py successfully and smoke-tested all four Python command-line scripts, including generation of the 15-record authentication fixture. See validation/python-test-results.txt. The three JSON outputs in validation/ are outputs computed FROM FICTIONAL FIXTURES, not collected security-platform results or student evidence.

Tested: deterministic fixture count, training threshold source, success association, negative source, input sorting, window expiry, inclusive time boundary, user separation, late-success exclusion, timezone checking, threshold validation, basic IOC syntax/training namespace checks, credential-bearing URL rejection, known-file size/hash/strings and missing-file handling.

Not tested here: VM creation, hypervisor isolation, OS installers, container deployments, Elastic/Logstash/Kibana execution, Sysmon XML acceptance, PowerShell on Windows, Wazuh configuration ingestion, MISP operation, pfSense enforcement, Suricata rule compilation or capture processing, Greenbone scans, REMnux operation, Graylog/syslog-ng ingestion, external CTF completion, or any student evidence.

Configuration fragments require review and validation using the installed product's own tools. Unit tests are not a security audit or production readiness certificate. The authentication helper emits at most one threshold alert per source/account for an entire input file; it is not a continuous SIEM detector and does not model repeated episodes or every correlation edge case. The IOC validator supports a narrow training subset only. No external service was modified.
