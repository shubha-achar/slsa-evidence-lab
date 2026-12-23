#!/usr/bin/env bash
# slsa-framework/verifier v0.1.4 ("slsa-verifier build"). Flags from vfout/help/new_*.txt.
# Run 1 (51274827915) showed: --vsa replaces the PASS/FAIL roster on stdout, and GitHub buildType checks refuse to
# run without expected_branch/tag params; so each variant runs once for the roster and once with --vsa.
set -u; source vf/lib.sh; OUT=vfout/slsa-verifier-new; mkdir -p $OUT
V=bin/slsa-verifier-new
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); art=$(m $s art); b=$(m $s bundle); src=$(m $s source_uri); iss=$(m $s issuer)
  san=$(m $s san); sanre=$(m $s san_re); key=$(m $s key); sub=$(m $s subject)
  [ -f "$b" ] || { mkdir -p $OUT/$s; echo "no bundle file $b" > $OUT/$s/_missing; continue; }
  a=(); [ -n "$art" ] && a=("$art"); [ -n "$sub" ] && a=(--subject "$sub")
  k=(); [ -n "$key" ] && k=(--key "$key")
  signer=""; [ -n "$san" ] && signer="sigstore::$iss::$san"; [ -n "$sanre" ] && signer="sigstore(identityMatch=regex)::$iss::$sanre"
  cb=$(claimed_builder "$b"); tb=(); [ -n "$cb" ] && tb=(-p "trusted_builders:[$cb]")
  run2() { local l=$1; shift; rec $s $l $V build "$@" -v "$b" "${a[@]}"; rec $s ${l}_vsa $V build "$@" --vsa "$b" "${a[@]}"; }
  # 1) defaults (permissive): what a user gets with no flags (level 0 = every applicable control)
  run2 default "${k[@]}" --skip-buildtype-checks
  # 2) level 1 / level 2 asked, no signer given
  run2 level1 "${k[@]}" --skip-buildtype-checks -p "expected_source:$src" "${tb[@]}" --level 1
  run2 level2_require_sig "${k[@]}" --skip-buildtype-checks --require-signatures -p "expected_source:$src" "${tb[@]}" --level 2
  # 3) signer pinned to the identity that really signed (what a careful user would do)
  if [ -n "$signer" ]; then
    run2 signer_pinned_L2 "${k[@]}" --skip-buildtype-checks --signer "$signer" -p "expected_source:$src" "${tb[@]}" --level 2
  fi
  # trusted_builders = the builder.id the statement claims (most favourable allowlist for each sample; run 3)
  # 4) GitHub samples: the expected branch the consumer believes in (main); F2 claims a tag
  case $s in gh-b0[1-3]|F1a|F1b|F2|I1|I2)
    rec $s expected_branch_main $V build "${k[@]}" --require-signatures -p "expected_source:$src" -p expected_branch:main "${tb[@]}" --level 2 -v "$b" "${a[@]}"
    rec $s expected_tag_v9 $V build "${k[@]}" --require-signatures -p "expected_source:$src" -p expected_tag:v9.9.9 "${tb[@]}" --level 2 -v "$b" "${a[@]}" ;;
  esac
done
