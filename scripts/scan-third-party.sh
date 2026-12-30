#!/usr/bin/env bash
# Scan all staged Maven runtime dependency JARs. Default: report policy failure without failing job.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="$ROOT/source/file-transfer/target"
OQS_VERSION="v2.2.1"
OQS_SHA256="ad7b476a429e67fd8ae28676dd62840da8256fe31921f7f168bbfa64d2e161b4"
ENFORCE=false
case "${1:-}" in
  "") ;;
  --enforce) ENFORCE=true ;;
  *) echo "Usage: $0 [--enforce]" >&2; exit 2 ;;
esac
if [[ $# -gt 1 ]]; then echo "Unexpected argument" >&2; exit 2; fi

# Resolve an explicitly provided binary before changing working directories.
if [[ -n "${OQS_SCANNER:-}" ]]; then
  OQS_SCANNER="$(realpath "$OQS_SCANNER")"
fi

if [[ ! -d "$TARGET/scan-input" ]]; then
  echo "Missing staged dependencies; run mvn -f source/file-transfer/pom.xml clean package" >&2
  exit 2
fi
cd "$TARGET"
mapfile -d '' jars < <(find scan-input -type f -name '*.jar' -print0 | sort -z)
if [[ ${#jars[@]} -eq 0 ]]; then
  echo "No dependency JARs found in scan-input." >&2
  exit 2
fi
if [[ -n "$(find scan-input -mindepth 1 ! -type d ! \( -type f -name '*.jar' \) -print -quit)" ]]; then
  echo "Scan input directory may contain only dependency JARs and directories." >&2
  exit 2
fi
binary_args=()
for jar in "${jars[@]}"; do
  binary_args+=(--binary-path "$jar")
done
mkdir -p reports scanner-tools
# Clear only outputs owned by this script; don't reuse a report from a prior scan.
rm -f reports/{findings.json,cbom.json,results.sarif,scan.stdout.txt,scan.stderr.txt,scan-exit-code.txt,scanner-version.txt,provenance.json,summary.json,inputs.json}

# Record the exact bytes scanned for every resolved dependency.
python3 - "${jars[@]}" <<'PY'
import hashlib, json, pathlib, sys
inputs = []
for name in sys.argv[1:]:
    path = pathlib.Path(name)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    inputs.append({'file': name, 'sha256': digest})
pathlib.Path('reports/inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
PY

if [[ -n "${OQS_SCANNER:-}" ]]; then
  SCANNER="$OQS_SCANNER"
else
  if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    echo "Automatic scanner installation supports Linux x86_64 only." >&2
    exit 2
  fi
  SCANNER="$TARGET/scanner-tools/oqs-scanner"
  curl --fail --location --silent --show-error --retry 3 \
    "https://github.com/jimbo111/open-quantum-secure/releases/download/$OQS_VERSION/oqs-scanner-linux-amd64" \
    -o "$SCANNER" || exit 2
  chmod +x "$SCANNER"
fi
# Verify the exact binary used in the research spike before executing.
printf '%s  %s\n' "$OQS_SHA256" "$SCANNER" | sha256sum -c - || exit 2
"$SCANNER" version > reports/scanner-version.txt

scan_rc=0
"$SCANNER" scan \
  --path scan-input \
  --scan-type binary \
  "${binary_args[@]}" \
  --engine binary-scanner \
  --offline --no-config --no-cache \
  --fail-on high --verbose \
  --format json --output reports/findings.json \
  --output-format cbom=reports/cbom.json \
  --output-format sarif=reports/results.sarif \
  > reports/scan.stdout.txt 2> reports/scan.stderr.txt || scan_rc=$?
printf '%s\n' "$scan_rc" > reports/scan-exit-code.txt

# Validate output envelopes and distinguish scanner errors from policy violations.
python3 - "$scan_rc" "$OQS_SHA256" "$ENFORCE" <<'PY'
import collections
import json
import pathlib
import sys

rc, scanner_hash, enforcement = sys.argv[1:]
rc = int(rc)
p = pathlib.Path("reports")
def read(name):
    return json.loads((p / name).read_text())

try:
    findings, cbom, sarif = (read(n) for n in ("findings.json", "cbom.json", "results.sarif"))
    inputs = read("inputs.json")
    allowed_paths = {entry["file"] for entry in inputs}
    policy = findings["policy"]
    rows = findings["findings"]
    if (findings["version"] != "v2.2.1" or findings["engines"] != ["binary-scanner"]
            or not isinstance(rows, list)
            or type(policy["pass"]) is not bool
            or rc not in (0, 1) or (rc == 0) != policy["pass"]
            or cbom["bomFormat"] != "CycloneDX"
            or not isinstance(cbom["components"], list)
            or sarif["version"] != "2.1.0"
            or not sarif["runs"]):
        raise ValueError("unexpected output envelope or exit/policy mismatch")
    if any(f["sourceEngine"] != "binary-scanner" or
           f["location"]["file"] not in allowed_paths for f in rows):
        raise ValueError("findings outside the expected binary input")
    summary = {
        "artifacts": inputs,
        "artifactCount": len(inputs),
        "findings": len(rows),
        "bySeverity": dict(collections.Counter(f["severity"] for f in rows)),
        "byQuantumRisk": dict(collections.Counter(f["quantumRisk"] for f in rows)),
        "policyPass": policy["pass"],
        "policyViolations": len(policy["violations"]),
        "scannerExitCode": rc,
        "enforced": enforcement == "true",
        "cbomSpecVersion": cbom["specVersion"],
        "cbomComponentTypes": dict(collections.Counter(c["type"] for c in cbom["components"])),
    }
except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
    print(f"Scanner execution/report validation failed: {error}", file=sys.stderr)
    sys.exit(2)

provenance = {
    "application": "pkg:maven/com.xsparq.testbed/file-transfer-service@0.1.0",
    "artifacts": inputs,
    "dependencyRelationship": "Maven-resolved runtime dependencies, including transitive dependencies",
    "integrity": "SHA-256 recorded at scan time; not checked against pre-approved artifact hashes",
    "scanner": "jimbo111/open-quantum-secure@v2.2.1",
    "scannerSha256": scanner_hash,
    "scanMode": "binary-scanner",
    "runtimeReachability": "not established",
}
for name, data in (("summary.json", summary), ("provenance.json", provenance)):
    (p / name).write_text(json.dumps(data, indent=2) + "\n")
print(json.dumps(summary, indent=2))
PY

if [[ "$scan_rc" -eq 1 ]]; then
  echo "High-severity policy gate failed (scanner exit 1). Reports are preserved."
  if [[ "$ENFORCE" == "true" ]]; then exit 1; fi
fi
