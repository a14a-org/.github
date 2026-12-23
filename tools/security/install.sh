#!/usr/bin/env bash
# Install the scanners for linux x64 into <dir>. Every download has a fixed version and checksum.
# Usage: install.sh <dir>
set -euo pipefail
dir=${1:?usage: install.sh <dir>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$dir/bin" "$dir/dl"
[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || { echo "install.sh supports linux x64 only" >&2; exit 1; }

# get <file> <sha256> <url>: download, then refuse anything that is not the pinned file
get() {
  curl -fsSL --retry 3 --retry-all-errors --max-time 120 -o "$dir/dl/$1" "$3"
  echo "$2  $dir/dl/$1" | sha256sum -c --quiet -
}

# renovate: depName=gitleaks/gitleaks
GITLEAKS=v8.30.1 GITLEAKS_SHA=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
# renovate: depName=google/osv-scanner
OSV=v2.8.0 OSV_SHA=8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494
# renovate: depName=zizmorcore/zizmor
ZIZMOR=v1.33.1 ZIZMOR_SHA=3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43
# renovate: depName=hadolint/hadolint
HADOLINT=v2.17.0 HADOLINT_SHA=f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3

gh=https://github.com
get gitleaks.tgz "$GITLEAKS_SHA" "$gh/gitleaks/gitleaks/releases/download/$GITLEAKS/gitleaks_${GITLEAKS#v}_linux_x64.tar.gz" & p1=$!
get osv-scanner "$OSV_SHA" "$gh/google/osv-scanner/releases/download/$OSV/osv-scanner_linux_amd64" & p2=$!
get zizmor.tgz "$ZIZMOR_SHA" "$gh/zizmorcore/zizmor/releases/download/$ZIZMOR/zizmor-x86_64-unknown-linux-gnu.tar.gz" & p3=$!
get hadolint "$HADOLINT_SHA" "$gh/hadolint/hadolint/releases/download/$HADOLINT/hadolint-linux-x86_64" & p4=$!
# --target keeps the packages out of the runner's own Python
# --no-deps: the list is complete, and uv.toml replaces one version that Semgrep pins
python3 -m pip install -q --disable-pip-version-check --no-warn-script-location --only-binary :all: \
  --require-hashes --no-deps --target "$dir/semgrep" -r "$here/semgrep-requirements.txt" & p5=$!
for p in $p1 $p2 $p3 $p4 $p5; do wait "$p"; done

tar -xzf "$dir/dl/gitleaks.tgz" -C "$dir/bin" gitleaks
tar -xzf "$dir/dl/zizmor.tgz" -C "$dir/dl"
install -m 755 "$(find "$dir/dl" -type f -name zizmor | head -1)" "$dir/bin/zizmor"
install -m 755 "$dir/dl/osv-scanner" "$dir/dl/hadolint" "$dir/bin/"
# shellcheck disable=SC2016  # expanded when the wrapper runs
printf '#!/bin/sh\nPYTHONPATH="%s" PATH="%s/bin:$PATH" exec python3 "%s/bin/semgrep" "$@"\n' "$dir/semgrep" "$dir/semgrep" "$dir/semgrep" > "$dir/bin/semgrep"
chmod 755 "$dir/bin/semgrep"
rm -rf "$dir/dl"
for t in "gitleaks version" "osv-scanner --version" "zizmor --version" "hadolint --version" "semgrep --version"; do
  # shellcheck disable=SC2086
  echo "$t: $("$dir/bin/"$t 2>&1 | head -1)"
done
