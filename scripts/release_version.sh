#!/usr/bin/env bash
# Prints the version of Cargo.toml and whether it is the newest one, for the outputs of
# .github/workflows/release.yml:
#
#   version=0.2.0
#   latest=true
#
# On a tag (GITHUB_REF_TYPE and GITHUB_REF_NAME, which GitHub Actions sets) it fails if the
# tag is not the one of that version, so that no release says a version and is another one.
set -euo pipefail
cd "$(dirname "$0")/.."

version="$(awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml)"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Cargo.toml has no version X.Y.Z: '$version'" >&2
  exit 1
fi
if [ "${GITHUB_REF_TYPE:-}" = tag ] && [ "$GITHUB_REF_NAME" != "v$version" ]; then
  echo "the tag is $GITHUB_REF_NAME, and the version of Cargo.toml is $version" >&2
  exit 1
fi
# Only the tags that make a release: not v0.2.0-rc1, which `sort -V` puts after v0.2.0
newest="$({ git tag --list | grep -xE 'v[0-9]+\.[0-9]+\.[0-9]+' || true; echo "v$version"; } \
  | sort -V | tail -n 1)"
echo "version=$version"
if [ "$newest" = "v$version" ]; then echo "latest=true"; else echo "latest=false"; fi
