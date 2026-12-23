#!/usr/bin/env bash
# AMPEL v1.5.0 with the policylabs SLSA Build L2 policy set. Flags from vfout/help/ampel_verify.txt.
set -u; source vf/lib.sh; OUT=vfout/ampel; mkdir -p $OUT
A=bin/ampel
SET=vf/policy/ampel/slsa-build-2.json
cp $SET $OUT/policy-set.json
claimed() { # print builder.id and buildType claimed in the statement (bundle, DSSE or plain statement)
  jq -r '(.dsseEnvelope.payload // .payload // empty)' "$1" | base64 -d 2>/dev/null > /tmp/st.json || true
  [ -s /tmp/st.json ] || cp "$1" /tmp/st.json
  jq -r '[(.predicate.runDetails.builder.id // .predicate.builder.id // ""), (.predicate.buildDefinition.buildType // .predicate.buildType // ""), ((.predicate.buildDefinition.resolvedDependencies // .predicate.materials // [])[0].uri // "")] | @tsv' /tmp/st.json
}
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); art=$(m $s art); b=$(m $s bundle); iss=$(m $s issuer); san=$(m $s san); sanre=$(m $s san_re)
  sw=$(m $s signer_wf); sub=$(m $s subject); key=$(m $s key)
  [ -f "$b" ] || continue
  IFS=$'\t' read -r cb cbt cbp < <(claimed "$b")
  exp_b="$cb"; [ -n "$sw" ] && exp_b="https://github.com/$sw"
  [ $s = F2 ] && exp_b="https://github.com/shubha-achar/slsa-evidence-lab/.github/workflows/release.yml"
  ctx=$(jq -nc --arg b "$exp_b" --arg t "${cbt:-none}" --arg p "${cbp%%@*}" '{builderId:$b, buildType:$t, buildPoint:($p|if .=="" then "none" else . end)}')
  mkdir -p $OUT/$s; echo "$ctx" > $OUT/$s/context.json
  subj=(); [ -n "$art" ] && subj=(--subject-file "$art"); [ -n "$sub" ] && subj=(--subject-hash "$sub")
  [ ${#subj[@]} -eq 0 ] && subj=(--subject-hash "sha256:0000000000000000000000000000000000000000000000000000000000000000")
  k=(); [ -n "$key" ] && k=(--key "$key")
  mkdir -p $OUT/$s
  # 1) evidence handed over with -a, no signer pinned (AMPEL admits it, verified or not)
  rec $s no_signer $A verify artifact "${subj[@]}" -p $SET -a "$b" "${k[@]}" --context-json "$ctx" -f vsa --attest-results --attest-format vsa --results-path $OUT/$s/no_signer.vsa.json
  # 2) signer pinned to the identity that really signed
  if [ -n "$san" ]; then
    rec $s signer_pinned $A verify artifact "${subj[@]}" -p $SET -a "$b" --signer "sigstore::$iss::$san" --context-json "$ctx" -f vsa --attest-results --attest-format vsa --results-path $OUT/$s/signer_pinned.vsa.json
  fi
  # 3) for the inconsistent forgery: signer pinned to the identity the consumer expects (release.yml)
  if [ $s = F2 ]; then
    rec $s signer_expected $A verify artifact "${subj[@]}" -p $SET -a "$b" --signer "sigstore::$iss::https://github.com/shubha-achar/slsa-evidence-lab/.github/workflows/release.yml@refs/tags/v9.9.9" --context-json "$ctx" -f vsa
  fi
done
