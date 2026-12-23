#!/usr/bin/env bash
# archived slsa-framework/slsa-verifier v2.7.1. Flags from vfout/help/legacy_*.txt.
# Run 2 (51276932411): verify-artifact trusts only slsa-github-generator builders unless --builder-id is given;
# verify-github-attestation / verify-npm-package require --builder-id. Run 3 passes the claimed builder.id.
set -u; source vf/lib.sh; OUT=vfout/slsa-verifier-legacy; mkdir -p $OUT
V=bin/slsa-verifier-legacy; export REC_TIMEOUT=120
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); art=$(m $s art); b=$(m $s bundle); src=$(m $s source_uri); img=$(m $s image)
  cb=""; [ -f "$b" ] && cb=$(claimed_builder "$b")
  case $kind in
    image|image-unsigned)
      rec $s verify_image $V verify-image "$img" --source-uri "$src" --print-provenance
      [ -n "$cb" ] && rec $s verify_image_builder $V verify-image "$img" --source-uri "$src" --builder-id "$cb" --print-provenance ;;
    unsigned|dsse-nokey)
      rec $s verify_artifact $V verify-artifact /dev/null --provenance-path "$b" --source-uri "$src" --print-provenance ;;
    *)
      rec $s verify_artifact $V verify-artifact "$art" --provenance-path "$b" --source-uri "$src" --print-provenance
      if [ -n "$cb" ]; then
        rec $s verify_artifact_builder $V verify-artifact "$art" --provenance-path "$b" --source-uri "$src" --builder-id "$cb" --print-provenance
        rec $s verify_github_attestation $V verify-github-attestation "$art" --attestation-path "$b" --source-uri "$src" --builder-id "$cb" --print-attestation
      fi
      if [ $s = np-01 ]; then
        rec $s verify_npm $V verify-npm-package "$art" --attestations-path samples/np-01/attestations.json --package-name html-validate --package-version 11.30.0 --source-uri "$src" --builder-id "$cb" --print-provenance
      fi ;;
  esac
done
