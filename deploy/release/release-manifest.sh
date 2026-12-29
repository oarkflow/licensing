#!/usr/bin/env bash
# SHA-256 checksums + release manifest JSON for artifacts.
# Usage: release-manifest.sh <artifact...>  (writes checksums.txt + release-manifest.json beside cwd)
set -euo pipefail
[ "$#" -ge 1 ] || { echo "usage: $0 <artifact...>" >&2; exit 2; }
for f in "$@"; do [ -f "$f" ] || { echo "missing artifact: $f" >&2; exit 1; }; done
sha256sum "$@" > checksums.txt
python3 - "$@" <<'PY'
import hashlib, json, pathlib, sys, datetime
arts = []
for name in sys.argv[1:]:
    data = pathlib.Path(name).read_bytes()
    arts.append({"file": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
doc = {"product": "licensing", "version": "0.3.0",
       "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "reproducible_build": "CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags '-s -w -X main.buildVersion=0.3.0'",
       "artifacts": arts}
pathlib.Path("release-manifest.json").write_text(json.dumps(doc, indent=2) + "\n")
print(f"release-manifest.json + checksums.txt: {len(arts)} artifacts")
PY
cat checksums.txt
