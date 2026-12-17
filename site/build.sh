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
COMMIT="${VERCEL_GIT_COMMIT_SHA:-$(cd "$REPO" && git rev-parse HEAD 2>/dev/null || echo unknown)}"
BRANCH="${VERCEL_GIT_COMMIT_REF:-$(cd "$REPO" && git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)}"
# Stamp the version, commit, zip hash and (on preview builds) branch into the pages and version.json.
python3 - "$SITE/public" "$VERSION" "$ZIP" "$SHA" "$COMMIT" "$BRANCH" "${VERCEL_ENV:-local}" <<'PY'
import html, json, re, sys
pub, version, zipname, sha, commit, branch, env = sys.argv[1:8]
short = commit[:7]
note = "" if env == "production" else " · preview of branch " + html.escape(branch)
subs = [
    (r'/plugin/atestra-plugin-[0-9A-Za-z.\-]*\.zip', '/plugin/' + zipname),
    (r'Plugin zip, version [^<]*<', 'Plugin zip, version %s<' % version),
    (r'data-v>[^<]*<', 'data-v>v%s<' % version),
    (r'data-commit>[^<]*<', 'data-commit>%s<' % short),
    (r'/commit/[0-9a-f]+"', '/commit/%s"' % commit),
    (r'data-sha>[^<]*<', 'data-sha>%s<' % sha),
    (r'data-channel>[^<]*<', 'data-channel>%s<' % note),
]
for name in ("index.html", "install.html"):
    path = "%s/%s" % (pub, name)
    s = open(path).read()
    for pat, rep in subs:
        s = re.sub(pat, lambda m: rep, s)
    open(path, "w").write(s)
json.dump({"version": version, "zip": "/plugin/" + zipname, "sha256": sha, "commit": commit,
           "branch": branch, "environment": env}, open(pub + "/version.json", "w"), indent=2)
PY
# Snapshot GitHub stars and review issues into public/reviews.json. The page refreshes this live from
# api.github.com; the snapshot is the fallback. If GitHub can't be reached it records that instead of guessing.
python3 - "$SITE/public/reviews.json" <<'PY'
import json, sys, time, urllib.request
out = sys.argv[1]
api = "https://api.github.com/repos/jwhits24/atestra"
def get(url):
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "atestra-site-build"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)
data = {"ok": False, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
try:
    repo = get(api)
    issues = []
    for page in range(1, 11):  # every review issue, up to 1,000
        batch = get(api + "/issues?labels=review&state=all&per_page=100&sort=created&direction=desc&page=%d" % page)
        issues += batch
        if len(batch) < 100:
            break
    keep = ("number", "title", "body", "html_url", "created_at", "state", "state_reason", "author_association")
    data.update(ok=True, stars=repo["stargazers_count"], forks=repo["forks_count"],
                issues=[dict({k: i.get(k) for k in keep}, user={"login": i["user"]["login"]},
                             labels=[{"name": l["name"]} for l in i.get("labels", [])])
                        for i in issues if "pull_request" not in i])
except Exception as e:
    data["error"] = type(e).__name__
json.dump(data, open(out, "w"), indent=1)
PY
echo "Built $ZIP sha256=$SHA"
