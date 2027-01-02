#!/usr/bin/env bash
# Builds the Mamochi agent for every supported platform into OUTDIR and
# writes OUTDIR/index.json for the hub's download buttons.
#
#   scripts/build-agents.sh OUTDIR [HUB_URL]
#
# Builds keep their symbols: a stripped Windows build was reported by Microsoft
# Defender as ransomware, and anyone can inspect an unstripped one.
#
# HUB_URL becomes the agent's default hub, so users only need to run
# "mamochi" and "mamochi link".
set -euo pipefail
out=${1:?usage: build-agents.sh OUTDIR [HUB_URL]}
hub=${2:-}
# Without git (release builds from a tarball) keep the version in the source.
vflag=""
if v=$(git describe --tags --always 2>/dev/null); then vflag="-X main.version=$v"; fi
mkdir -p "$out"

targets=(
  "windows amd64 Windows .exe"
  "windows arm64 Windows_ARM .exe"
  "darwin arm64 macOS_Apple_Silicon "
  "darwin amd64 macOS_Intel "
  "linux amd64 Linux "
  "linux arm64 Linux_ARM "
)

json="["
for t in "${targets[@]}"; do
  read -r os arch label ext <<<"$t"
  file="mamochi-$os-$arch$ext"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-X main.defaultHub=$hub $vflag" \
    -o "$out/$file" ./cmd/mamochi
  size=$(du -m "$out/$file" | cut -f1)
  # The link carries the hash, so a CDN never serves an older build.
  sum=$(sha256sum "$out/$file" | cut -c1-12)
  [[ $json == "[" ]] || json+=","
  json+="{\"file\":\"$file\",\"os\":\"$os\",\"arch\":\"$arch\",\"label\":\"${label//_/ }\",\"size\":\"${size} MB\",\"v\":\"$sum\"}"
done
json+="]"
printf '%s\n' "$json" >"$out/index.json"
(cd "$out" && sha256sum mamochi-* >SHA256SUMS)
echo "built ${#targets[@]} agents into $out"
