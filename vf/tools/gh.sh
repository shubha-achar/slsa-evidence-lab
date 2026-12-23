#!/usr/bin/env bash
# gh attestation verify on every sample. Flags only from vfout/help/gh_attestation_verify.txt.
set -u; source vf/lib.sh; OUT=vfout/gh; mkdir -p $OUT
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); art=$(m $s art); b=$(m $s bundle); iss=$(m $s issuer); repo=$(m $s repo)
  pred=$(m $s pred); alg=$(m $s alg); sw=$(m $s signer_wf); img=$(m $s image); sanre=$(m $s san_re); san=$(m $s san)
  case $kind in
    image)
      rec $s default gh attestation verify "oci://$img" -R "$repo" --format json
      rec $s signer_ok gh attestation verify "oci://$img" -R "$repo" --signer-workflow "$sw" --format json
      rec $s signer_release gh attestation verify "oci://$img" -R "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --format json
      rec $s from_oci gh attestation verify "oci://$img" -R "$repo" --bundle-from-oci --format json ;;
    image-unsigned)
      rec $s default gh attestation verify "oci://$img" --owner docker-library --format json
      rec $s from_oci gh attestation verify "oci://$img" --owner docker-library --bundle-from-oci --format json ;;
    *)
      [ -z "$art" ] && art=/dev/null
      if [ "$iss" = "https://token.actions.githubusercontent.com" ]; then
        rec $s default gh attestation verify "$art" -b "$b" -R "$repo" --predicate-type "$pred" --format json
        [ -n "$sw" ] && rec $s signer_ok gh attestation verify "$art" -b "$b" -R "$repo" --predicate-type "$pred" --signer-workflow "$sw" --format json
        rec $s signer_release gh attestation verify "$art" -b "$b" -R "$repo" --predicate-type "$pred" --signer-workflow "$repo/.github/workflows/release.yml" --format json
        rec $s deny_selfhosted gh attestation verify "$art" -b "$b" -R "$repo" --predicate-type "$pred" --deny-self-hosted-runners --format json
        rec $s source_ref_main gh attestation verify "$art" -b "$b" -R "$repo" --predicate-type "$pred" --source-ref refs/heads/main --format json
        [ $s = F2 ] && rec $s source_ref_claimed_v9 gh attestation verify "$art" -b "$b" -R "$repo" --predicate-type "$pred" --source-ref refs/tags/v9.9.9 --format json
        # no -b: fetch from GitHub's attestation API (only what the API accepted on upload is there)
        [ -f "$art" ] && rec $s api_fetch gh attestation verify "$art" -R "$repo" --predicate-type "$pred" --format json
      else
        idflag=(--cert-identity "$san"); [ -n "$sanre" ] && idflag=(--cert-identity-regex "$sanre")
        rec $s default gh attestation verify "$art" -b "$b" --owner "${repo%%/*}" --cert-oidc-issuer "$iss" "${idflag[@]}" --predicate-type "$pred" --digest-alg "$alg" --format json
        rec $s with_repo gh attestation verify "$art" -b "$b" -R "$repo" --cert-oidc-issuer "$iss" "${idflag[@]}" --predicate-type "$pred" --digest-alg "$alg" --format json
      fi ;;
  esac
done
