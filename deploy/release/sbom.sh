#!/usr/bin/env bash
# Offline CycloneDX 1.5 SBOM from go.mod + pnpm-lock.yaml (+ TS SDK lock).
# No network, no extra tools beyond python3. Usage: sbom.sh [out.json]
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="${1:-sbom.cdx.json}"
python3 - "$OUT" <<'PY'
import json, re, sys, pathlib, datetime
out = sys.argv[1]
components, seen = [], set()
def add(kind, name, version, purl):
    key = (kind, name, version)
    if key in seen or not version: return
    seen.add(key)
    components.append({"type": "library", "name": name, "version": version,
                       "purl": purl, "properties": [{"name": "licensing:ecosystem", "value": kind}]})
# Go modules (direct + indirect, from go.mod require blocks)
gomod = pathlib.Path("go.mod").read_text()
for name, ver in re.findall(r'^\s+([\w.\-/]+)\s+(v[\w.\-+]+)', gomod, re.M):
    add("golang", name, ver, f"pkg:golang/{name}@{ver}")
# npm/pnpm packages from lockfiles: keys like "  react@18.3.1:" / "  '@scope/name@1.2.3':"
for lock in ["pnpm-lock.yaml", "sdks/typescript/pnpm-lock.yaml"]:
    p = pathlib.Path(lock)
    if not p.exists(): continue
    in_pkgs = False
    for line in p.read_text().splitlines():
        if line.startswith("packages:"): in_pkgs = True; continue
        if in_pkgs and re.match(r'^[a-z]', line): in_pkgs = False
        if not in_pkgs: continue
        m = re.match(r"^  '?((?:@[\w.\-]+/)?[\w.\-]+)@([\w.\-+]+)(?:\(.*\))?':?\s*$", line)
        if m:
            name, ver = m.group(1), m.group(2)
            add("npm", name, ver, f"pkg:npm/{name}@{ver}")
components.sort(key=lambda c: (c["properties"][0]["value"], c["name"], c["version"]))
doc = {
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "metadata": {
    "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "tools": [{"vendor": "oarkflow", "name": "deploy/release/sbom.sh", "version": "0.3.0"}],
    "component": {"type": "application", "name": "licensing", "version": "0.3.0"},
    "properties": [{"name": "licensing:sbom-scope",
                    "value": "go.mod requires + pnpm-lock packages (root + TS SDK); transitive Go modules beyond go.mod and OS packages not included"}],
  },
  "components": components,
}
pathlib.Path(out).write_text(json.dumps(doc, indent=2) + "\n")
go = sum(1 for c in components if c["properties"][0]["value"] == "golang")
print(f"SBOM {out}: {len(components)} components ({go} go, {len(components)-go} npm)")
PY
