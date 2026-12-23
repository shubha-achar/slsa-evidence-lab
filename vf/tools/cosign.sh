#!/usr/bin/env bash
# cosign verify-blob-attestation (blobs) / verify-attestation --policy (images). Flags from vfout/help/cosign_*.txt.
set -u; source vf/lib.sh; OUT=vfout/cosign; mkdir -p $OUT
C=bin/cosign
cp vf/policy/cosign-builder.rego $OUT/policy.rego
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); art=$(m $s art); b=$(m $s bundle); iss=$(m $s issuer); san=$(m $s san); sanre=$(m $s san_re)
  pred=$(m $s pred); key=$(m $s key); img=$(m $s image); repo=$(m $s repo)
  t=slsaprovenance1; [ "$pred" = "https://slsa.dev/provenance/v0.2" ] && t=slsaprovenance02
  id=(--certificate-identity "$san"); [ -n "$sanre" ] && id=(--certificate-identity-regexp "$sanre")
  [ -z "$san" ] && [ -z "$sanre" ] && id=(--certificate-identity-regexp '.*')
  case $kind in
    bundle)
      rec $s keyless $C verify-blob-attestation --bundle "$b" --type $t --certificate-oidc-issuer "$iss" "${id[@]}" "$art"
      rec $s any_identity $C verify-blob-attestation --bundle "$b" --type $t --certificate-oidc-issuer "$iss" --certificate-identity-regexp '.*' "$art"
      if [ "$iss" = "https://token.actions.githubusercontent.com" ]; then
        rec $s gh_claims $C verify-blob-attestation --bundle "$b" --type $t --certificate-oidc-issuer "$iss" "${id[@]}" \
          --certificate-github-workflow-repository "$repo" --certificate-github-workflow-ref refs/heads/main "$art"
      fi ;;
    key)
      rec $s key $C verify-blob-attestation --bundle "$b" --type $t --key "$key" "$art" ;;
    unsigned|dsse-nokey)
      rec $s no_material $C verify-blob-attestation --bundle "$b" --type $t --certificate-oidc-issuer "$iss" --certificate-identity-regexp '.*' --check-claims=false ;;
    image|image-unsigned)
      rec $s policy $C verify-attestation --type $t --policy $OUT/policy.rego --certificate-oidc-issuer "$iss" --certificate-identity-regexp '^https://github\.com/shubha-achar/slsa-evidence-lab/' "$img"
      rec $s nopolicy $C verify-attestation --type $t --certificate-oidc-issuer "$iss" --certificate-identity-regexp '.*' "$img" ;;
  esac
done
