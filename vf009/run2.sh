#!/usr/bin/env bash
# Mailbox request 009, second pass: cases fixed or added after run 52142908980.
#  - tk-04 with the key recorded in its Rekor entry 4189840004 (the first run used the
#    tektoncd release key, which did not sign this attestation)
#  - GCB payloads: show why the DSSE is not recognised (extra top-level "slsaProvenance")
#  - prove the no-network namespace really has no network
set -u
source vf/lib.sh
V=bin/slsa-verifier-new
I=vf009/inputs
W=vfwork
OUT=vfout/slsa-verifier-new
mkdir -p "$OUT" "$W" vfout/notes
note() { echo "$*" >> vfout/notes/notes.txt; }
payload() { jq -r '(.dsseEnvelope.payload // .payload)' "$1" | base64 -d; }
principal() { grep -o 'key::[^ ,;)"]*' "$OUT/$1/$2.stdout" | head -1; }
spki_principal() { echo "key::ecdsa-sha2-nistp256::sha256:$(openssl pkey -pubin -in "$1" -outform DER | sha256sum | cut -d' ' -f1)"; }

### C-tk-04 with the Rekor-entry key ######################################
T4=$I/tk-04.dsse.json; K4=$I/tk-04.rekor.pub; TB="https://tekton.dev/chains/v2"
TV="-p expected_source:github.com/tektoncd/pipeline --skip-buildtype-checks -v --subject sha256:8cf2bd722c977489cc7456e0762dd904a1cd7c259b0bc9cd0d6c46240d8b5faa"
note "tk-04 rekor key spki principal=$(spki_principal $K4)"
rec C-tk-04-rekorkey key_L1                $V build $TV --key $K4 -p "trusted_builders:[$TB]" --level 1 $T4
rec C-tk-04-rekorkey key_reqsig_L2         $V build $TV --key $K4 --require-signatures -p "trusted_builders:[$TB]" --level 2 $T4
PT=$(principal C-tk-04-rekorkey key_reqsig_L2); [ -n "$PT" ] || PT=$(spki_principal $K4); note "tk-04 reported principal=$PT"
rec C-tk-04-rekorkey key_reqsig_L2_builder $V build $TV --key $K4 --require-signatures -p "trusted_builders:[$TB]" --builder "$TB=$PT" --level 2 $T4
rec C-tk-04-rekorkey key_reqsig_L3_builder $V build $TV --key $K4 --require-signatures -p "trusted_builders:[$TB]" --builder "$TB=$PT" --level 3 $T4
rec C-tk-04-rekorkey key_reqsig_L2_signer  $V build $TV --key $K4 --require-signatures -p "trusted_builders:[$TB]" --signer "$PT" --level 2 $T4
rec C-tk-04-rekorkey key_reqsig_noparams   $V build --skip-buildtype-checks -v --key $K4 --require-signatures $T4
rec C-tk-04-rekorkey key_reqsig_buildtype_builder $V build -v --key $K4 --require-signatures -p expected_source:github.com/tektoncd/pipeline -p "trusted_builders:[$TB]" --builder "$TB=$PT" --level 2 $T4

### C-gcp: payload carries an extra top-level field ########################
mkdir -p vfout/keys
for k in global.key global-pae-provenanceSigner_1.key; do
  curl -sSfL "https://raw.githubusercontent.com/slsa-framework/slsa-verifier/v2.7.1/verifiers/internal/gcb/keys/materials/$k" -o vfout/keys/gcb_$k
done
sha256sum vfout/keys/* > vfout/keys/SHA256SUMS
b64url2std() { tr '_-' '/+' | awk '{l=length($0)%4; if(l==2)$0=$0"=="; else if(l==3)$0=$0"="; print}'; }
for g in gcp-01:global.key:sha256:1a033b002f89ed2b8ea733162497fb70f1a4049a7f8602d6a33682b4ad9921fd:github.com/laurentsimon/gcb-tests \
         gcp-12:global-pae-provenanceSigner_1.key:sha256:f54a58bc1aac5ea1a25d796ae155dc228b3f0e11d046ae276b39c4bf2f13d8c4:github.com/khalkie/gcb-repo-staging; do
  IFS=: read -r id key alg dig src <<<"$g"
  s=C-$id-shape; K=vfout/keys/gcb_$key
  jq '.provenance_summary.provenance[0].envelope' $I/$id.gcloud.json > $W/$id.env.json
  jq -r .payload $W/$id.env.json | b64url2std | base64 -d > $W/$id.payload.json
  mkdir -p vfout/gcp; jq -c 'keys' $W/$id.payload.json > vfout/gcp/$id.payload_top_keys.json
  S=$(jq -r '.signatures[0].sig' $W/$id.env.json | b64url2std)
  # original payload bytes, std base64 sig (signature still valid for PAE signers)
  jq --arg s "$S" '{payloadType, payload, signatures:[{keyid:.signatures[0].keyid, sig:$s}]}' $W/$id.env.json > $W/$id.orig.dsse.json
  # same payload minus the extra top-level slsaProvenance field (signature no longer matches)
  P2=$(jq -c 'del(.slsaProvenance)' $W/$id.payload.json | base64 -w0)
  jq --arg p "$P2" '.payload=$p' $W/$id.orig.dsse.json > $W/$id.stripped.dsse.json
  GB=$(jq -r '.predicate.builder.id' $W/$id.payload.json); note "$id builder.id=$GB"
  GV="-p expected_source:$src --skip-buildtype-checks -v --subject $alg:$dig"
  rec $s orig_key_reqsig_L1       $V build $GV --key $K --require-signatures -p "trusted_builders:[$GB]" --level 1 $W/$id.orig.dsse.json
  rec $s stripped_nokey_L1        $V build $GV -p "trusted_builders:[$GB]" --level 1 $W/$id.stripped.dsse.json
  rec $s stripped_key_reqsig_L1   $V build $GV --key $K --require-signatures -p "trusted_builders:[$GB]" --level 1 $W/$id.stripped.dsse.json
  cp $W/$id.orig.dsse.json $W/$id.stripped.dsse.json vfout/gcp/
done

### B8b: prove the unshare -n namespace has no network ######################
rec B8b-netprobe curl_in_netns   sudo unshare -n -- curl -sS -m 10 -o /dev/null -w '%{http_code}\n' https://rekor.sigstore.dev/api/v1/log
rec B8b-netprobe ip_addr_in_netns sudo unshare -n -- ip -o addr
rec B8b-netprobe curl_outside    curl -sS -m 10 -o /dev/null -w '%{http_code}\n' https://rekor.sigstore.dev/api/v1/log
rec B8b-netprobe gh-b01_no_network_again sudo unshare -n -- sudo -u "$(id -un)" env HOME="$(mktemp -d)" $V build -p expected_source:github.com/shubha-achar/slsa-evidence-lab --skip-buildtype-checks -v --require-signatures -p "trusted_builders:[$(claimed_builder vf/samples/gh-b01/provenance.sigstore.json)]" --level 2 vf/samples/gh-b01/provenance.sigstore.json vf/samples/gh-b01/artifact.txt

cp vf009/run2.sh vfout/notes/run2.sh
