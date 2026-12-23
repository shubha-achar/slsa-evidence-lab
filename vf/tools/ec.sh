#!/usr/bin/env bash
# Conforma ec v0.10.99. Flags from vfout/help/ec_validate_*.txt.
set -u; source vf/lib.sh; OUT=vfout/ec; mkdir -p $OUT
E=bin/ec; P=vf/policy/ec-policy.yaml; cp $P $OUT/policy.yaml
# throwaway key for the (deprecated) VSA output; private key never leaves the job
export COSIGN_PASSWORD=vf-throwaway
mkdir -p /tmp/vsakey && (cd /tmp/vsakey && "$GITHUB_WORKSPACE/bin/cosign" generate-key-pair >/dev/null 2>&1)
cp /tmp/vsakey/cosign.pub $OUT/vsa-signing-key.pub 2>/dev/null || true
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); img=$(m $s image); iss=$(m $s issuer); b=$(m $s bundle)
  mkdir -p $OUT/$s
  case $kind in
    image|image-unsigned)
      rec $s validate_image $E validate image --image "$img" --policy $P --certificate-oidc-issuer "$iss" \
        --certificate-identity-regexp '^https://github\.com/shubha-achar/slsa-evidence-lab/' --rekor-url https://rekor.sigstore.dev \
        --info --show-successes --output json=$OUT/$s/validate_image.json --output text
      rec $s skip_image_sig $E validate image --image "$img" --policy $P --certificate-oidc-issuer "$iss" \
        --certificate-identity-regexp '^https://github\.com/shubha-achar/slsa-evidence-lab/' --rekor-url https://rekor.sigstore.dev \
        --skip-image-sig-check --info --show-successes --output json=$OUT/$s/skip_image_sig.json --output text \
        --vsa --vsa-signing-key /tmp/vsakey/cosign.key --vsa-upload local@$OUT/$s/vsa ;;
    *)
      # claims-only: hand the decoded statement to the same policy as ec's attestation input shape (no signature involved)
      [ -f "$b" ] || continue
      jq -r '(.dsseEnvelope.payload // .payload // empty)' "$b" | base64 -d 2>/dev/null > /tmp/st.json || true
      [ -s /tmp/st.json ] || cp "$b" /tmp/st.json
      jq '{attestations:[{statement:.}]}' /tmp/st.json > $OUT/$s/input.json
      rec $s validate_input_claims_only $E validate input $OUT/$s/input.json --policy $P --info --show-successes --output json=$OUT/$s/validate_input.json --output text ;;
  esac
done
