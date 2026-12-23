#!/usr/bin/env bash
# witness v0.12.0 verify: one honest attempt on the key-signed sample (gh-b04) and a keyless one (F1a).
# witness verifies witness policies over witness attestation collections; a bare SLSA statement is foreign to it.
set -u; source vf/lib.sh; OUT=vfout/witness; mkdir -p $OUT
W=bin/witness
$W sign --help > $OUT/witness_sign_help.txt 2>&1 || true
cd /tmp && openssl genpkey -algorithm ed25519 -out pol.key 2>/dev/null && openssl pkey -in pol.key -pubout -out pol.pub && cd - >/dev/null
cp /tmp/pol.pub $OUT/policy-signer.pub
KEYID=$(sha256sum samples/gh-b04/cosign.pub | cut -d' ' -f1)
jq -n --arg id "$KEYID" --arg k "$(base64 -w0 samples/gh-b04/cosign.pub)" '{
  expires: "2027-12-31T00:00:00Z",
  steps: {build: {name: "build", attestations: [{type: "https://slsa.dev/provenance/v1"}],
                  functionaries: [{type: "publickey", publickeyid: $id}]}},
  publickeys: {($id): {keyid: $id, key: $k}}}' > $OUT/policy.json
rec policy sign $W sign -f $OUT/policy.json -k /tmp/pol.key -o $OUT/policy.signed.json
for s in gh-b04 F1a; do
  b=$(m $s bundle); art=$(m $s art); mkdir -p $OUT/$s
  jq '.dsseEnvelope' "$b" > $OUT/$s/envelope.json
  rec $s verify $W verify -p $OUT/policy.signed.json -k $OUT/policy-signer.pub -a $OUT/$s/envelope.json -f "$art"
done
