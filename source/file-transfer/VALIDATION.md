# Local validation record — 2026-12-30

Actual tests performed on the newly built fixture:
- Parsed POM XML and workflow YAML; verified triggers, read-only permissions and
  always-run artifact step. All shell steps and standalone scan script passed bash -n.
  This is syntax/basic structure validation, not GitHub-hosted workflow execution.
- Compiled Java with OpenJDK 21's compiler module and the real checksum-verified
  JSch 0.2.15 JAR retained from the research spike (manually staged for this local test).
- Ran the new fixture: "Prepared synthetic mission document transfer via JSch 0.2.15";
  "Destination: 127.0.0.1:2222; connected: false".
- Ran the actual OQS v2.2.1 executable from the spike through the new script, with
  the exact binary-only scanner command and artifact hash verification.
- Default script: exit 0; underlying OQS exit 1, policy FAIL.
- Enforced script: exit 1; underlying OQS exit 1, policy FAIL.
- Extra input file: script rejected the contaminated directory (exit 2).
- Both valid runs generated JSON, SARIF and CBOM and the script verified expected
  envelopes and binary-only input locations. 98 total findings and 38 policy violations.

Maven was downloaded and launched locally (3.9.11). Direct dependency/plugin
resolution failed due to workspace DNS. A separate proxy-configured dependency tree
attempt began resolving plugins but did not finish within its 45-second limit.
The full Maven lifecycle and GitHub-hosted workflow remain unverified. Local
compilation used the Java compiler module directly with -source 21 -target 21;
no Maven result is claimed. The scanner's default remote download route is not
re-executed here; the existing verified release executable was used via OQS_SCANNER.

No existing Scenario 1 workflow or files were modified. No remote branch/commit/PR
was created. Runtime cryptographic negotiation was not tested.
