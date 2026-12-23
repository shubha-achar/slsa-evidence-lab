#!/usr/bin/env bash
# Conforma ec v0.10.99. Flags from vfout/help/ec_validate_*.txt.
# Run 1 (51274827915): --vsa-upload needs --vsa-expiration 0 (or a VSA public key); source_code_reference_provided
# needs the image's expected git source, given here through --images (ApplicationSnapshot spec).
set -u; source vf/lib.sh; OUT=vfout/ec; mkdir -p $OUT
E=bin/ec; P=vf/policy/ec-policy.yaml; cp $P $OUT/policy.yaml
# same policy minus the one Tekton-only rule, to see what the rest of @slsa3 decides on GitHub provenance
python3 - "$P" > $OUT/policy-no-tekton-rule.yaml <<'PY'
import sys
t = open(sys.argv[1]).read()
t = t.replace('      include:\n        - "@slsa3"\n', '      include:\n        - "@slsa3"\n      exclude:\n        - attestation_type.pipelinerun_attestation_found\n')
print(t, end="")
PY
# run 3: also drop the rule that cannot parse GitHub's resolvedDependencies uri form (git+URL@refs/heads/main)
sed 's/        - attestation_type.pipelinerun_attestation_found/        - attestation_type.pipelinerun_attestation_found\n        - slsa_source_correlated.expected_source_code_reference/' $OUT/policy-no-tekton-rule.yaml > $OUT/policy-github-shaped.yaml
# run 2: ec could not decrypt a password-protected cosign key; run 3 uses an empty password
export COSIGN_PASSWORD=
mkdir -p /tmp/vsakey && (cd /tmp/vsakey && "$GITHUB_WORKSPACE/bin/cosign" generate-key-pair >/dev/null 2>&1)
cp /tmp/vsakey/cosign.pub $OUT/vsa-signing-key.pub 2>/dev/null || true
# the commit the images were built from = the commit attest-build-provenance recorded for I1 (the prepare run)
SHA=$(jq -r .dsseEnvelope.payload samples/I1/provenance.sigstore.json | base64 -d | jq -r ".predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit")
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); img=$(m $s image); iss=$(m $s issuer); b=$(m $s bundle)
  mkdir -p $OUT/$s
  case $kind in
    image|image-unsigned)
      # the commit the lab images claim (F1-style predicates and attest-build-provenance both record the workflow commit)
      jq -n --arg i "$img" --arg u "https://github.com/shubha-achar/slsa-evidence-lab" --arg r "$SHA" \
        '{components:[{name:"vf", containerImage:$i, source:{git:{url:$u, revision:$r}}}]}' > $OUT/$s/snapshot.json
      for pol in policy policy-no-tekton-rule policy-github-shaped; do
        rec $s validate_image_$pol $E validate image --images $OUT/$s/snapshot.json --policy $OUT/$pol.yaml --certificate-oidc-issuer "$iss" \
          --certificate-identity-regexp '^https://github\.com/shubha-achar/slsa-evidence-lab/' --rekor-url https://rekor.sigstore.dev \
          --info --show-successes --output json=$OUT/$s/validate_image_$pol.json --output text
      done
      rec $s vsa $E validate image --images $OUT/$s/snapshot.json --policy $OUT/policy-github-shaped.yaml --certificate-oidc-issuer "$iss" \
        --certificate-identity-regexp '^https://github\.com/shubha-achar/slsa-evidence-lab/' --rekor-url https://rekor.sigstore.dev \
        --output json=$OUT/$s/vsa_run.json --vsa --vsa-signing-key /tmp/vsakey/cosign.key --vsa-expiration 0 --vsa-upload local@$OUT/$s/vsa \
        --attestation-output-dir $OUT/$s/vsa_out ;;
    *)
      [ -f "$b" ] || continue
      jq -r '(.dsseEnvelope.payload // .payload // empty)' "$b" | base64 -d 2>/dev/null > /tmp/st.json || true
      [ -s /tmp/st.json ] || cp "$b" /tmp/st.json
      jq '{attestations:[{statement:.}]}' /tmp/st.json > $OUT/$s/input.json
      rec $s validate_input_claims_only $E validate input $OUT/$s/input.json --policy $OUT/policy-github-shaped.yaml --info --show-successes --output json=$OUT/$s/validate_input.json --output text ;;
  esac
done
