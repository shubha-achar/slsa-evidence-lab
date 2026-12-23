#!/usr/bin/env bash
# slsa-framework/verifier v0.1.4 ("slsa-verifier build"). Flags from vfout/help/new_*.txt.
set -u; source vf/lib.sh; OUT=vfout/slsa-verifier-new; mkdir -p $OUT
V=bin/slsa-verifier-new
for s in $(jq -r '.[].id' samples/meta.json); do
  kind=$(m $s kind); art=$(m $s art); b=$(m $s bundle); src=$(m $s source_uri); iss=$(m $s issuer)
  san=$(m $s san); sanre=$(m $s san_re); key=$(m $s key); sub=$(m $s subject)
  [ -f "$b" ] || { mkdir -p $OUT/$s; echo "no bundle file $b" > $OUT/$s/_missing; continue; }
  a=(); [ -n "$art" ] && a=("$art"); [ -n "$sub" ] && a=(--subject "$sub")
  k=(); [ -n "$key" ] && k=(--key "$key")
  signer=""; [ -n "$san" ] && signer="sigstore::$iss::$san"; [ -n "$sanre" ] && signer="sigstore(identityMatch=regex)::$iss::$sanre"
  # 1) defaults (permissive): what a user gets with no flags
  rec $s default $V build "${k[@]}" --skip-buildtype-checks -v --vsa "$b" "${a[@]}"
  # 2) signatures required, expected source given
  rec $s require_sig $V build "${k[@]}" --require-signatures -p "expected_source:$src" -v --vsa "$b" "${a[@]}"
  # 3) signer pinned to the identity that really signed (what a careful user would do)
  if [ -n "$signer" ]; then
    rec $s signer_pinned $V build "${k[@]}" --signer "$signer" -p "expected_source:$src" -v --vsa "$b" "${a[@]}"
    rec $s signer_pinned_L2 $V build "${k[@]}" --signer "$signer" -p "expected_source:$src" --level 2 -v --vsa "$b" "${a[@]}"
  fi
done
