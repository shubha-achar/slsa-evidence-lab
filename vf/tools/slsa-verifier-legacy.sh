#!/usr/bin/env bash
# archived slsa-framework/slsa-verifier v2.7.1. Flags from vfout/help/legacy_*.txt.
set -u; source vf/lib.sh; OUT=vfout/slsa-verifier-legacy; mkdir -p $OUT
V=bin/slsa-verifier-legacy; export REC_TIMEOUT=120
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); art=$(m $s art); b=$(m $s bundle); src=$(m $s source_uri); img=$(m $s image)
  case $kind in
    image|image-unsigned)
      rec $s verify_image $V verify-image "$img" --source-uri "$src" --print-provenance ;;
    *)
      [ -z "$art" ] && art=/dev/null
      rec $s verify_artifact $V verify-artifact "$art" --provenance-path "$b" --source-uri "$src" --print-provenance
      rec $s verify_github_attestation $V verify-github-attestation "$art" --attestation-path "$b" --source-uri "$src" --print-attestation
      if [ $s = np-01 ]; then
        rec $s verify_npm $V verify-npm-package "$art" --attestations-path samples/np-01/attestations.json --package-name html-validate --package-version 11.30.0 --source-uri "$src" --print-provenance
      fi ;;
  esac
done
