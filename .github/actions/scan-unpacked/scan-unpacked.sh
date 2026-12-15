#!/usr/bin/env bash
# Adds Trivy's findings for a UPX-packed Go binary in an image to the image
# scan's JSON report. Trivy finds no Go module list in a packed binary, so the
# image scan alone misses the binary's Go modules. Programs embedded in the
# binary, such as a bundled collector, are still not read.
#
# Environment: IMAGE, BINARY (absolute path in the image), REPORT (Trivy JSON
# report to extend), CACHE_DIR (Trivy cache holding a vulnerability database)
# and, optionally, IGNOREFILE.
set -euo pipefail

case "$BINARY" in
  /*) ;;
  *)
    echo "BINARY must be an absolute path, got: $BINARY" >&2
    exit 1
    ;;
esac
rel=${BINARY#/}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The unpacked copy goes to the binary's own path under a scan root, so Trivy
# names it, and matches ignore-file paths, as the image scan would. The
# directories are made here so the runner user can remove what the container
# writes into them.
mkdir -p "$work/root/$(dirname "$rel")"

# Unpack with upx installed from the image's Alpine repositories. The container
# exits 3 when the binary is not packed. Any other upx error, such as a missing
# binary, fails the step.
rc=0
docker run --rm --user 0 --entrypoint sh -v "$work/root:/out" "$IMAGE" -c '
  set -e
  # Exit 3 means "not packed", so an apk failure must not pass its own status.
  apk add --no-cache -q upx || exit 1
  if out=$(upx -q -d -o "/out$1" "$1" 2>&1); then
    exit 0
  elif printf "%s" "$out" | grep -q NotPackedException; then
    exit 3
  else
    printf "%s\n" "$out" >&2
    exit 1
  fi
' sh "$BINARY" || rc=$?

case "$rc" in
  0)
    if [ ! -f "$work/root/$rel" ]; then
      echo "The unpacked $BINARY did not reach $work/root" >&2
      exit 1
    fi
    ;;
  3)
    # A binary that is not packed needs no unpacking, as long as the image scan
    # really did read it.
    if jq -e --arg t "$rel" 'any(.Results[]?; .Target == $t and .Type == "gobinary")' "$REPORT" >/dev/null; then
      echo "$BINARY is not UPX-packed, and the image scan already reads its Go modules"
      exit 0
    fi
    echo "$BINARY is not UPX-packed, and the image scan found no Go modules in it" >&2
    exit 1
    ;;
  *)
    exit "$rc"
    ;;
esac

# The severities and --ignore-unfixed match the image scan's in the workflows.
# Keep them in step.
ignore=()
if [ -n "${IGNOREFILE:-}" ]; then
  ignore=(--ignorefile "$IGNOREFILE")
fi
trivy rootfs --quiet --cache-dir "$CACHE_DIR" --skip-db-update --skip-java-db-update \
  --scanners vuln --pkg-types library --severity CRITICAL,HIGH,MEDIUM,LOW \
  --ignore-unfixed --list-all-pkgs ${ignore[@]+"${ignore[@]}"} \
  --format json --output "$work/unpacked.json" "$work/root"

# With --list-all-pkgs, a Go binary Trivy can read always gives a result, even
# with no findings. No result means the scan read nothing, which would pass.
if ! jq -e '(.Results // []) | length > 0' "$work/unpacked.json" >/dev/null; then
  echo "Trivy found no Go modules in the unpacked $BINARY" >&2
  exit 1
fi

jq -s '.[0] + {Results: ((.[0].Results // []) + .[1].Results)}' \
  "$REPORT" "$work/unpacked.json" > "$work/merged.json"
mv "$work/merged.json" "$REPORT"
jq -r '.Results[] | "Added \(.Target): \((.Packages // []) | length) packages, \((.Vulnerabilities // []) | length) findings"' \
  "$work/unpacked.json"
