# XSPARQ Scenario 2 — third-party binary cryptography

Minimal Java file transfer fixture for the synthetic Mission Support Information System.
It demonstrates inherited cryptographic risk through the genuine, pinned Maven artifact
`com.github.mwiede:jsch:0.2.15` (SSH/SFTP). The service only prepares a session in memory;
it does **not** connect to a server, authenticate, transfer a document, or establish
runtime algorithm reachability. Intentionally includes classical cryptography for research.

## Install in your repository

Extract the ZIP **into the root of xsparq-testbed**. The files are additive:
`.github/workflows/third-party-crypto-scan.yml`, `scripts/scan-third-party.sh`,
and `source/file-transfer/`. Existing Scenario 1 files and its job ID are unchanged.
Use a separate branch (for example, `add-file-transfer-service`) after Scenario 1 is merged
if independent PR checks are desired. No third-party binary, generated report, or executable
is checked in.

## Run locally

Prerequisites: Linux x86_64 (or WSL2), Java 21 JDK, Maven, Python 3.11+, curl, SHA-256 tools.
From repository root:

```bash
mvn -B -ntp -f source/file-transfer/pom.xml clean package
java -cp 'source/file-transfer/target/classes:source/file-transfer/target/scan-input/*' \
  com.xsparq.testbed.transfer.FileTransferService
bash scripts/scan-third-party.sh
```

Maven builds the service and stages all runtime dependency JARs, including transitive
dependencies, into target/scan-input. Group IDs are included in filenames to avoid
collisions. Adding or upgrading a runtime dependency in pom.xml automatically includes
its resolved JARs on the next scan; the entire resolved set is scanned each time.
Each JAR's filename and SHA-256 are recorded in inputs.json and provenance.json.
These hashes identify the scanned bytes; they are not an approved-hash allowlist.
The tool downloader still verifies the pinned scanner binary hash
before running it. If already downloaded, use:

```bash
OQS_SCANNER=/absolute/path/to/oqs-scanner bash scripts/scan-third-party.sh
```

To make high-severity findings block the command:

```bash
bash scripts/scan-third-party.sh --enforce
```

- Report-only (default): a completed scan with findings and policy failure returns 0;
  the scanner's actual exit (1) and policy result are persisted. Scan/report errors fail.
- Enforcement: a completed scan with high-or-higher findings returns 1.
- Integrity/contamination or invalid/missing output checks fail instead of interpreting
  scanner failure as a clean result. Scanner version changes require review of its version and checksum pins.

## GitHub Actions

The dedicated **Scene 2 - Third-party binary crypto scan** workflow runs on relevant
pull requests, pushes to main, and manual dispatch (after the workflow exists on the
default branch). PRs and main pushes enforce the high-severity gate. Manual runs
are report-only by default; check `enforce` to enable blocking. The workflow compiles, smoke-tests,
scans, gives a job summary, and uploads evidence even if a gate fails. Only repository
read access is requested; SARIF stays as an artifact (no Code Scanning upload).
The workflow uses tagged official GitHub Actions, matching the lab's workflow style.
Review and pin approved full commit SHAs before using in production.

Download artifact `scenario-2-dependency-crypto-evidence` from a workflow run.
It contains raw findings.json, cbom.json (CycloneDX), results.sarif, scanner logs,
version, exit code, inputs.json, derived summary.json, and provenance.json.

## Expected and measured results

Historical single-JSch baseline (before generalizing dependency staging):
our local direct Java compile/smoke test plus exact OQS v2.2.1 binary script reproduced
98 findings: 24 critical, 14 high, 3 medium, 11 low, 46 info; 25 quantum-vulnerable;
38 critical/high policy violations; 59 cryptographic assets and 21 library-like
components in the CycloneDX 1.7 CBOM. Scanner exit was 1. Report-only mode exited 0,
enforced mode exited 1. A contaminated input directory was rejected (exit 2).
The raw scanner output is authoritative; the summary distinguishes policy from
job exit. These measurements do not imply successful GitHub-hosted execution.
The local fixture was compiled directly with the JDK compiler module using the
previously downloaded checksum-verified JAR; see validation notes for Maven status.

## Digital-twin consumption

Use the per-JAR filenames and SHA-256 hashes in provenance.json as artifact identities.
The POM declares a direct application-to-JSch dependency. Associate findings with
that specific JAR and its class locations. The scanner's CBOM alone does not prove
accurate dependency relationships: in the spike every library-like entry provided
all 59 assets. Do not present those raw links as a validated supply-chain graph.
Do not interpret unknown runtime reachability as absence of risk.

Scenario 1 remains source analysis in the document service; Scenario 2 scans only
compiled third-party dependency bytecode, never first-party code or publisher sources.
