#!/bin/sh
# Builds the atestra.io static site: packages the plugin (repo root, minus site/, maintenance/,
# .github/ and git files) as public/plugin/atestra-plugin-<version>.zip and writes
# public/marketplace.json pinning that zip by SHA-256. Run from anywhere; needs only python3 (Vercel's build image has it).
set -eu
SITE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SITE/.." && pwd)"
VERSION="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$REPO/.claude-plugin/plugin.json")"
ZIP="atestra-plugin-$VERSION.zip"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir "$STAGE/atestra"
(cd "$REPO" && git ls-files -z 2>/dev/null || find . -type f -print0) | (cd "$REPO" && xargs -0 -I{} sh -c 'case "$1" in site/*|./site/*|.github/*|./.github/*|maintenance/*|./maintenance/*|.git/*|./.git/*) ;; *) mkdir -p "$2/atestra/$(dirname "$1")" && cp -p "$1" "$2/atestra/$1";; esac' _ {} "$STAGE")
chmod +x "$STAGE/atestra/scripts/run.sh"
rm -rf "$SITE/public/plugin" && mkdir -p "$SITE/public/plugin"
python3 - "$STAGE" "$SITE/public/plugin/$ZIP" <<'PY'
import os, sys, zipfile
stage, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(stage):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        for f in sorted(files):
            if f == '.DS_Store':
                continue
            full = os.path.join(root, f)
            rel = os.path.relpath(full, stage)
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100755 if os.access(full, os.X_OK) else 0o100644) << 16
            with open(full, 'rb') as fh:
                z.writestr(info, fh.read())
PY
SHA="$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$SITE/public/plugin/$ZIP")"
cat > "$SITE/public/marketplace.json" <<JSON
{
  "name": "atestra",
  "owner": { "name": "Atestra", "url": "https://atestra.io" },
  "description": "Atestra: verifiable authority for AI agents",
  "plugins": [
    {
      "name": "atestra",
      "description": "Sign, policy-check and receipt every Claude Code tool call. Open source, Apache-2.0.",
      "source": { "source": "archive", "url": "https://atestra.io/plugin/$ZIP", "sha256": "$SHA" }
    }
  ]
}
JSON
for f in "$SITE/public/index.html" "$SITE/public/install.html"; do sed -i.bak "s#/plugin/atestra-plugin-[0-9.]*\.zip#/plugin/$ZIP#g; s#Plugin zip, version [0-9.]*<#Plugin zip, version $VERSION<#g" "$f" && rm -f "$f.bak"; done
echo "Built $ZIP sha256=$SHA"
