# shellcheck shell=bash
# rec SAMPLE LABEL cmd... : run a verifier command, keep cmd/stdout/stderr/exit per (sample,label)
# OUT must be set (e.g. vfout/<tool>). Never echoes outputs to the job log.
rec() {
  local s=$1 l=$2; shift 2
  local d="$OUT/$s"; mkdir -p "$d"
  printf '%q ' "$@" > "$d/$l.cmd"; echo >> "$d/$l.cmd"
  timeout "${REC_TIMEOUT:-300}" "$@" > "$d/$l.stdout" 2> "$d/$l.stderr" < /dev/null
  local rc=$?
  echo "$rc" > "$d/$l.exit"
  printf '%s\t%s\t%s\n' "$s" "$l" "$rc" >> "$OUT/results.tsv"
  echo "$s $l exit=$rc"
  return 0
}
# m SAMPLE FIELD : read a field from samples/meta.json ("" when null)
m() { jq -r --arg s "$1" --arg f "$2" '.[] | select(.id==$s) | .[$f] // ""' samples/meta.json; }
ids() { jq -r --arg k "$1" '.[] | select(.kind|test($k)) | .id' samples/meta.json; }
# restore the cc-01 bundle (kept out of the public repo) from the secret
restore_cc01() {
  if [ -n "${VF_CC01_BUNDLE_B64:-}" ]; then
    printf '%s' "$VF_CC01_BUNDLE_B64" | base64 -d > samples/cc-01/attestation.sigstore.json
  fi
}
