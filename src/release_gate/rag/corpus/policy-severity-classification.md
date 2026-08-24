# Org security policy: severity classification

All four scanner categories (SAST, SCA, secret-scan, container-scan) map
native findings into one of five normalized severities: info, low,
medium, high, critical.

Critical is reserved for: any verified hardcoded live credential or secret
(all secret-scan findings default to critical); any CVE with a CVSS v3
base score of 9.0+ that is reachable from an untrusted input surface; any
SAST finding representing unauthenticated remote code execution or SQL
injection on a customer-data-bearing path.

Findings classified critical are subject to the release gate's hard-block
rule: no waiver, no override, no exception process. This is a structural
property of the gate-decision code, not merely a policy convention --
see docs/adr/0001-critical-findings-no-override-path.md. If a finding is
believed to be mis-classified as critical, the remedy is to correct the
classification (re-scan after a scanner-rule fix, or a documented
severity-remap change to policy config, which itself requires `admin`
role and produces an audit-log entry), never to request a waiver.
