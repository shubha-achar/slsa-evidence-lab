#!/usr/bin/env bash
# Mailbox request 009: check claims about slsa-framework/verifier v0.1.4.
# Runs only in CI. Every invocation is recorded by rec (cmd/stdout/stderr/exit).
set -u
source vf/lib.sh
V=bin/slsa-verifier-new
C=bin/cosign
I=vf009/inputs
W=vfwork
OUT=vfout/slsa-verifier-new
mkdir -p "$OUT" "$W" vfout/notes
note() { echo "$*" >> vfout/notes/notes.txt; }
payload() { jq -r '(.dsseEnvelope.payload // .payload)' "$1" | base64 -d; }
# key principal the tool reports as the signer (from a previous rec's stdout)
principal() { grep -o 'key::[^ ,;)"]*' "$OUT/$1/$2.stdout" | head -1; }
spki_principal() { echo "key::ecdsa-sha2-nistp256::sha256:$(openssl pkey -pubin -in "$1" -outform DER | sha256sum | cut -d' ' -f1)"; }
# bundle -> raw DSSE envelope (same bytes, no verification material)
to_dsse() { jq '.dsseEnvelope' "$1" > "$2"; }

GHL=github.com/shubha-achar/slsa-evidence-lab

### Help: every flag touching tlog / roots / timestamps / keys ###########
mkdir -p vfout/help
for c in "" build vsa source; do
  $V $c --help > "vfout/help/help_${c:-root}.txt" 2>&1; echo "exit=$?" >> "vfout/help/help_${c:-root}.txt"
done
grep -inE 'tlog|rekor|root|timestamp|tsa|trust|key|transparen|sigstore|offline|tuf' vfout/help/*.txt > vfout/help/grep_tlog_root_timestamp.txt

### Part A ################################################################
# A1: gh-b04 (cosign key-signed bundle with Rekor entry)
B4=vf/samples/gh-b04
A1V="-p expected_source:$GHL --skip-buildtype-checks -v"
TB4=$(claimed_builder $B4/customer-key.sigstore.json); note "gh-b04 builder.id=$TB4"
rec A1-gh-b04 bundle_nokey            $V build $A1V --level 1 $B4/customer-key.sigstore.json $B4/artifact.txt
rec A1-gh-b04 bundle_key_L1           $V build $A1V --key $B4/cosign.pub --level 1 $B4/customer-key.sigstore.json $B4/artifact.txt
rec A1-gh-b04 bundle_key_reqsig_L1    $V build $A1V --key $B4/cosign.pub --require-signatures --level 1 $B4/customer-key.sigstore.json $B4/artifact.txt
rec A1-gh-b04 bundle_key_reqsig_L2_tb $V build $A1V --key $B4/cosign.pub --require-signatures -p "trusted_builders:[$TB4]" --level 2 $B4/customer-key.sigstore.json $B4/artifact.txt
rec A1-gh-b04 bundle_key_rekorurl     $V build $A1V --key $B4/cosign.pub --rekor-url https://rekor.sigstore.dev --require-signatures --level 1 $B4/customer-key.sigstore.json $B4/artifact.txt
rec A1-gh-b04 bundle_key_signer       $V build $A1V --key $B4/cosign.pub --signer "$(spki_principal $B4/cosign.pub)" --require-signatures --level 1 $B4/customer-key.sigstore.json $B4/artifact.txt
# workaround: same signature, fed as a raw DSSE envelope
to_dsse $B4/customer-key.sigstore.json $W/gh-b04.dsse.json
rec A1-gh-b04 dsse_nokey_reqsig       $V build $A1V --require-signatures --level 1 $W/gh-b04.dsse.json $B4/artifact.txt
rec A1-gh-b04 dsse_key_L1             $V build $A1V --key $B4/cosign.pub --level 1 $W/gh-b04.dsse.json $B4/artifact.txt
rec A1-gh-b04 dsse_key_reqsig_L2_tb   $V build $A1V --key $B4/cosign.pub --require-signatures -p "trusted_builders:[$TB4]" --level 2 $W/gh-b04.dsse.json $B4/artifact.txt
P4=$(principal A1-gh-b04 dsse_key_reqsig_L2_tb); [ -n "$P4" ] || P4=$(spki_principal $B4/cosign.pub); note "gh-b04 key principal=$P4"
rec A1-gh-b04 dsse_key_reqsig_L2_signer  $V build $A1V --key $B4/cosign.pub --require-signatures -p "trusted_builders:[$TB4]" --signer "$P4" --level 2 $W/gh-b04.dsse.json $B4/artifact.txt
rec A1-gh-b04 dsse_key_reqsig_L2_builder $V build $A1V --key $B4/cosign.pub --require-signatures -p "trusted_builders:[$TB4]" --builder "${TB4%%@*}=$P4" --level 2 $W/gh-b04.dsse.json $B4/artifact.txt
rec A1-gh-b04 dsse_key_reqsig_L2_signer_vsa $V build $A1V --key $B4/cosign.pub --require-signatures -p "trusted_builders:[$TB4]" --signer "$P4" --level 2 --vsa $W/gh-b04.dsse.json $B4/artifact.txt
# negative: wrong key on the DSSE path
rec A1-gh-b04 dsse_wrongkey_reqsig    $V build $A1V --key $I/tk-04.tekton.pub --require-signatures --level 1 $W/gh-b04.dsse.json $B4/artifact.txt

# A2: S1 DigiCert-L1-shaped bundle (key hint + DigiCert RFC 3161 token, no tlog)
S=s1
payload $S/bundle.sigstore.json > $W/s1.statement.json
TBS=$(jq -r '.predicate.runDetails.builder.id // .predicate.builder.id // ""' $W/s1.statement.json)
SRCS=$(jq -r '.predicate.buildDefinition.externalParameters.source // .predicate.buildDefinition.resolvedDependencies[0].uri // .predicate.buildDefinition.externalParameters.workflow.repository // ""' $W/s1.statement.json | sed -E 's#^git\+##; s#^https?://##; s#@.*$##; s#\.git$##')
note "S1 predicateType=$(jq -r .predicateType $W/s1.statement.json) builder.id=$TBS source=$SRCS"
A2V="-p expected_source:$SRCS --skip-buildtype-checks -v"
rec A2-s1 bundle_nokey              $V build $A2V --level 1 $S/bundle.sigstore.json $S/artifact.txt
rec A2-s1 bundle_key_L1             $V build $A2V --key $S/l1.pub --level 1 $S/bundle.sigstore.json $S/artifact.txt
rec A2-s1 bundle_key_reqsig_L1      $V build $A2V --key $S/l1.pub --require-signatures --level 1 $S/bundle.sigstore.json $S/artifact.txt
rec A2-s1 bundle_key_reqsig_L2_tb   $V build $A2V --key $S/l1.pub --require-signatures -p "trusted_builders:[$TBS]" --level 2 $S/bundle.sigstore.json $S/artifact.txt
# no trusted-root flag exists; try the plausible spellings and passing the root as a key / extra file
rec A2-s1 flag_trusted_root         $V build $A2V --key $S/l1.pub --trusted-root $S/trusted_root_digicert_tsa.json --require-signatures --level 1 $S/bundle.sigstore.json $S/artifact.txt
rec A2-s1 flag_tsa_cert_chain       $V build $A2V --key $S/l1.pub --timestamp-certificate-chain $S/digicert-tsa-chain.crt --require-signatures --level 1 $S/bundle.sigstore.json $S/artifact.txt
rec A2-s1 root_as_key               $V build $A2V --key $S/l1.pub --key $S/trusted_root_digicert_tsa.json --require-signatures --level 1 $S/bundle.sigstore.json $S/artifact.txt
rec A2-s1 tsa_chain_as_key          $V build $A2V --key $S/l1.pub --key $S/digicert-tsa-chain.crt --require-signatures --level 1 $S/bundle.sigstore.json $S/artifact.txt
to_dsse $S/bundle.sigstore.json $W/s1.dsse.json
rec A2-s1 dsse_key_L1               $V build $A2V --key $S/l1.pub --level 1 $W/s1.dsse.json $S/artifact.txt
rec A2-s1 dsse_key_reqsig_L2_tb     $V build $A2V --key $S/l1.pub --require-signatures -p "trusted_builders:[$TBS]" --level 2 $W/s1.dsse.json $S/artifact.txt
PS=$(principal A2-s1 dsse_key_reqsig_L2_tb); [ -n "$PS" ] || PS=$(spki_principal $S/l1.pub); note "S1 key principal=$PS"
rec A2-s1 dsse_key_reqsig_L2_signer $V build $A2V --key $S/l1.pub --require-signatures -p "trusted_builders:[$TBS]" --signer "$PS" --level 2 $W/s1.dsse.json $S/artifact.txt
# oracle: cosign verifies the same bundle with the DigiCert TSA root
cosign_rec() { rec "$1" "$2" "$C" "${@:3}"; }
cosign_rec A2-s1 oracle_cosign verify-blob-attestation --rekor-threshold=0 --timestamp-threshold=1 --key $S/l1.pub --bundle $S/bundle.sigstore.json --trusted-root $S/trusted_root_digicert_tsa.json --type slsaprovenance1 $S/artifact.txt

# A3/A4: fresh cosign 3 key bundles, ephemeral key generated in this job
mkdir -p $W/keys vfout/fresh
export COSIGN_PASSWORD; COSIGN_PASSWORD=$(head -c 24 /dev/urandom | base64)
(cd $W/keys && ../../$C generate-key-pair > /dev/null 2>&1)
cp $W/keys/cosign.pub vfout/fresh/fresh.pub
printf 'vf009 fresh artifact %s\n' "$GITHUB_RUN_ID" > vfout/fresh/artifact.txt
cat > vfout/fresh/predicate.json <<EOF
{"buildDefinition":{"buildType":"https://slsa-evidence-lab.invalid/vf009/v1",
 "externalParameters":{"source":"git+https://$GHL@refs/heads/main"},
 "resolvedDependencies":[{"uri":"git+https://$GHL@refs/heads/main","digest":{"gitCommit":"$GITHUB_SHA"}}]},
 "runDetails":{"builder":{"id":"https://ci.example.com/vf009-builder"},"metadata":{"invocationId":"$GITHUB_RUN_ID"}}}
EOF
TBF=https://ci.example.com/vf009-builder
curl -sSfL https://raw.githubusercontent.com/sigstore/root-signing/refs/heads/main/targets/signing_config.v0.2.json -o vfout/fresh/signing_config.json
jq 'del(.rekorTlogUrls)' vfout/fresh/signing_config.json > vfout/fresh/signing_config_notlog.json
jq 'del(.rekorTlogUrls) | del(.tsaUrls)' vfout/fresh/signing_config.json > vfout/fresh/signing_config_notlog_notsa.json
FA="attest-blob --key $W/keys/cosign.key --type slsaprovenance1 --predicate vfout/fresh/predicate.json --yes"
cosign_rec A0-fresh sign_A4_rekor        $FA --bundle vfout/fresh/a4_rekor.sigstore.json vfout/fresh/artifact.txt
cosign_rec A0-fresh sign_A3_notlog       $FA --signing-config vfout/fresh/signing_config_notlog.json --bundle vfout/fresh/a3_notlog.sigstore.json vfout/fresh/artifact.txt
cosign_rec A0-fresh sign_A3b_notlog_notsa $FA --signing-config vfout/fresh/signing_config_notlog_notsa.json --bundle vfout/fresh/a3b_notlog_notsa.sigstore.json vfout/fresh/artifact.txt
rm -rf $W/keys; unset COSIGN_PASSWORD
cosign_rec A0-fresh oracle_A4 verify-blob-attestation --key vfout/fresh/fresh.pub --bundle vfout/fresh/a4_rekor.sigstore.json --type slsaprovenance1 vfout/fresh/artifact.txt
cosign_rec A0-fresh oracle_A3 verify-blob-attestation --rekor-threshold=0 --timestamp-threshold=1 --key vfout/fresh/fresh.pub --bundle vfout/fresh/a3_notlog.sigstore.json --type slsaprovenance1 vfout/fresh/artifact.txt
for b in a4_rekor a3_notlog a3b_notlog_notsa; do
  f=vfout/fresh/$b.sigstore.json; [ -s "$f" ] || { note "fresh $b: bundle not produced"; continue; }
  case $b in a4_rekor) s=A4-fresh-rekor;; a3_notlog) s=A3-fresh-notlog;; *) s=A3b-fresh-notlog-notsa;; esac
  jq '{mediaType, tlog:(.verificationMaterial.tlogEntries|length), tsa:(.verificationMaterial.timestampVerificationData.rfc3161Timestamps // []|length), hint:(.verificationMaterial.publicKey.hint // null)}' "$f" > vfout/fresh/$b.shape.json
  FV="-p expected_source:$GHL --skip-buildtype-checks -v"
  rec $s bundle_nokey            $V build $FV --level 1 $f vfout/fresh/artifact.txt
  rec $s bundle_key_L1           $V build $FV --key vfout/fresh/fresh.pub --level 1 $f vfout/fresh/artifact.txt
  rec $s bundle_key_reqsig_L1    $V build $FV --key vfout/fresh/fresh.pub --require-signatures --level 1 $f vfout/fresh/artifact.txt
  rec $s bundle_key_reqsig_L2_tb $V build $FV --key vfout/fresh/fresh.pub --require-signatures -p "trusted_builders:[$TBF]" --level 2 $f vfout/fresh/artifact.txt
  to_dsse $f $W/$b.dsse.json
  rec $s dsse_key_reqsig_L2_tb   $V build $FV --key vfout/fresh/fresh.pub --require-signatures -p "trusted_builders:[$TBF]" --level 2 $W/$b.dsse.json vfout/fresh/artifact.txt
  PF=$(principal $s dsse_key_reqsig_L2_tb); [ -n "$PF" ] || PF=$(spki_principal vfout/fresh/fresh.pub)
  rec $s dsse_key_reqsig_L2_signer  $V build $FV --key vfout/fresh/fresh.pub --require-signatures -p "trusted_builders:[$TBF]" --signer "$PF" --level 2 $W/$b.dsse.json vfout/fresh/artifact.txt
  rec $s dsse_key_reqsig_L2_builder $V build $FV --key vfout/fresh/fresh.pub --require-signatures -p "trusted_builders:[$TBF]" --builder "$TBF=$PF" --level 2 $W/$b.dsse.json vfout/fresh/artifact.txt
done

### Part B ################################################################
G1=vf/samples/gh-b01
TB1=$(claimed_builder $G1/provenance.sigstore.json); note "gh-b01 builder.id=$TB1"
BV="-p expected_source:$GHL --skip-buildtype-checks -v"
# B1
rec B1-gh-b01 level2_require_sig   $V build $BV --require-signatures -p "trusted_builders:[$TB1]" --level 2 $G1/provenance.sigstore.json $G1/artifact.txt
rec B1-gh-b01 level3_require_sig   $V build $BV --require-signatures -p "trusted_builders:[$TB1]" --level 3 $G1/provenance.sigstore.json $G1/artifact.txt
# B2/B3
rec B2-F2 level1                   $V build $BV -p "trusted_builders:[$(claimed_builder $I/f2.sigstore.json)]" --level 1 $I/f2.sigstore.json $I/f2.txt
rec B2-F2 level2_require_sig       $V build $BV --require-signatures -p "trusted_builders:[$(claimed_builder $I/f2.sigstore.json)]" --level 2 $I/f2.sigstore.json $I/f2.txt
rec B3-F1a level2_require_sig      $V build $BV --require-signatures -p "trusted_builders:[$(claimed_builder $I/f1a.sigstore.json)]" --level 2 $I/f1a.sigstore.json $I/f1a.txt
rec B3-F1a level3_require_sig      $V build $BV --require-signatures -p "trusted_builders:[$(claimed_builder $I/f1a.sigstore.json)]" --level 3 $I/f1a.sigstore.json $I/f1a.txt
# B4: unsigned/unverifiable inputs - is L0 a cap, or the result of failing controls?
rec B4-gh-b05 level1               $V build $BV --level 1 vf/samples/gh-b05/provenance_statement.json
rec B4-gh-b06 level1               $V build $BV -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 vf/samples/gh-b06/dsse.json
rec B4-db-01 level1_lab_source     $V build $BV -p "trusted_builders:[https://github.com/docker-library]" --level 1 $I/db-01.provenance.json --subject sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1
rec B4-db-01 level1_real_source    $V build -p expected_source:github.com/alpinelinux/docker-alpine --skip-buildtype-checks -v -p "trusted_builders:[https://github.com/docker-library]" --level 1 $I/db-01.provenance.json --subject sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1
rec B4-db-01 level3_real_source    $V build -p expected_source:github.com/alpinelinux/docker-alpine --skip-buildtype-checks -v -p "trusted_builders:[https://github.com/docker-library]" --level 3 $I/db-01.provenance.json --subject sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1
rec B4-db-01 level1_real_source_reqsig $V build -p expected_source:github.com/alpinelinux/docker-alpine --skip-buildtype-checks -v --require-signatures -p "trusted_builders:[https://github.com/docker-library]" --level 1 $I/db-01.provenance.json
payload $G1/provenance.sigstore.json > $W/gh-b01.statement.json
rec B4-gh-b01-unsigned level3      $V build $BV -p "trusted_builders:[$TB1]" --level 3 $W/gh-b01.statement.json $G1/artifact.txt
rec B4-gh-b01-unsigned level3_vsa  $V build $BV -p "trusted_builders:[$TB1]" --level 3 --vsa $W/gh-b01.statement.json $G1/artifact.txt
rec B4-gh-b01-unsigned level1_reqsig $V build $BV --require-signatures -p "trusted_builders:[$TB1]" --level 1 $W/gh-b01.statement.json $G1/artifact.txt
# B5: np-01 (GitLab CI, npm provenance)
curl -sSfL https://registry.npmjs.org/html-validate/-/html-validate-11.30.0.tgz -o $W/html-validate-11.30.0.tgz
sha256sum $W/html-validate-11.30.0.tgz >> vfout/notes/notes.txt
NP=$I/np-01.sigstore.json; NPB=$(claimed_builder $NP); NPSAN=https://gitlab.com/html-validate/html-validate//.gitlab-ci.yml@refs/heads/master
NV="-p expected_source:gitlab.com/html-validate/html-validate --skip-buildtype-checks -v"
rec B5-np-01 level2_require_sig    $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --level 2 $NP $W/html-validate-11.30.0.tgz
rec B5-np-01 level3_require_sig    $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --level 3 $NP $W/html-validate-11.30.0.tgz
# B6: VSA
rec B6-F1a vsa                     $V build $BV --require-signatures -p "trusted_builders:[$(claimed_builder $I/f1a.sigstore.json)]" --level 2 --vsa $I/f1a.sigstore.json $I/f1a.txt
rec B6-gh-b01 vsa                  $V build $BV --require-signatures -p "trusted_builders:[$TB1]" --level 2 --vsa $G1/provenance.sigstore.json $G1/artifact.txt
# B7: gh-b03 with an expectation no control reads
B3=vf/samples/gh-b03; TB3=$(claimed_builder $B3/customer.sigstore.json)
rec B7-gh-b03 expected_branch_main $V build --require-signatures -p expected_source:$GHL -p expected_branch:main -p "trusted_builders:[$TB3]" --level 2 -v $B3/customer.sigstore.json $B3/artifact.txt
rec B7-gh-b03 expected_tag_v9      $V build --require-signatures -p expected_source:$GHL -p expected_tag:v9.9.9 -p "trusted_builders:[$TB3]" --level 2 -v $B3/customer.sigstore.json $B3/artifact.txt
rec B7-gh-b03 no_extra_param       $V build --require-signatures -p expected_source:$GHL -p "trusted_builders:[$TB3]" --level 2 -v --skip-buildtype-checks $B3/customer.sigstore.json $B3/artifact.txt
rec B7-gh-b03 unknown_param        $V build --require-signatures -p expected_source:$GHL -p no_such_param:x -p "trusted_builders:[$TB3]" --level 2 -v --skip-buildtype-checks $B3/customer.sigstore.json $B3/artifact.txt
# B8a: gh-03 self-hosted runner (CodeBuild), public anyrayHQ/install
G3=$I/gh-03.sigstore.json; TG3=$(claimed_builder $G3); note "gh-03 builder.id=$TG3"
payload $G3 | jq '{subject, runner:(.predicate.runDetails.builder.id), internal:.predicate.buildDefinition.internalParameters}' > vfout/notes/gh-03.summary.json
G3SUB=$(payload $G3 | jq -r '.subject[] | select(.name|test("linux-x64$")) | .digest.sha256' | head -1)
G3V="-p expected_source:github.com/anyrayHQ/install --skip-buildtype-checks -v --subject sha256:$G3SUB"
rec B8a-gh-03 level2_require_sig   $V build $G3V --require-signatures -p "trusted_builders:[$TG3]" --level 2 $G3
rec B8a-gh-03 level3_require_sig   $V build $G3V --require-signatures -p "trusted_builders:[$TG3]" --level 3 $G3
rec B8a-gh-03 builder_level_cap1   $V build $G3V --require-signatures -p "trusted_builders:[$TG3]" --builder-level "$TG3=1" $G3
# B8b: trust data missing / unreachable, tampering, missing keys
export HOME_ORIG=$HOME
rec B8b-trust gh-b01_no_network    sudo unshare -n -- sudo -u "$(id -un)" env HOME="$(mktemp -d)" $V build $BV --require-signatures -p "trusted_builders:[$TB1]" --level 2 $G1/provenance.sigstore.json $G1/artifact.txt
rec B8b-trust gh-b01_proxy_blackhole env HOME="$(mktemp -d)" HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 $V build $BV --require-signatures -p "trusted_builders:[$TB1]" --level 2 $G1/provenance.sigstore.json $G1/artifact.txt
rec B8b-trust gh-b01_rekor_unreachable $V build $BV --rekor-url http://127.0.0.1:9 --require-signatures -p "trusted_builders:[$TB1]" --level 2 $G1/provenance.sigstore.json $G1/artifact.txt
to_dsse $G1/provenance.sigstore.json $W/gh-b01.dsse.json
rec B8b-trust gh-b01_keylessdsse_rekor_default     $V build $BV --require-signatures -p "trusted_builders:[$TB1]" --level 2 $W/gh-b01.dsse.json $G1/artifact.txt
rec B8b-trust gh-b01_keylessdsse_rekor_unreachable $V build $BV --rekor-url http://127.0.0.1:9 --require-signatures -p "trusted_builders:[$TB1]" --level 2 $W/gh-b01.dsse.json $G1/artifact.txt
rec B8b-trust gh-b01_keylessdsse_rekor_unreachable_noreq $V build $BV --rekor-url http://127.0.0.1:9 -p "trusted_builders:[$TB1]" --level 2 $W/gh-b01.dsse.json $G1/artifact.txt
jq '.dsseEnvelope.payload |= (@base64d | fromjson | .predicate.runDetails.builder.id = "https://evil.example/builder" | tojson | @base64)' $G1/provenance.sigstore.json > $W/gh-b01.tampered.sigstore.json
rec B8b-trust gh-b01_tampered_reqsig $V build $BV --require-signatures -p "trusted_builders:[https://evil.example/builder]" --level 1 $W/gh-b01.tampered.sigstore.json $G1/artifact.txt
rec B8b-trust gh-b01_tampered_noreq  $V build $BV -p "trusted_builders:[https://evil.example/builder]" --level 1 $W/gh-b01.tampered.sigstore.json $G1/artifact.txt
rec B8b-trust gh-b06_nokey_reqsig    $V build $BV --require-signatures -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 vf/samples/gh-b06/dsse.json
rec B8b-trust gh-b05_unsigned_reqsig $V build $BV --require-signatures --level 1 vf/samples/gh-b05/provenance_statement.json
rec B8b-trust missing_key_file       $V build $BV --key /nonexistent/key.pub --require-signatures --level 1 $W/gh-b04.dsse.json $B4/artifact.txt
rec B8b-trust tk-04_wrongkey_noreq   $V build -p expected_source:github.com/tektoncd/pipeline --skip-buildtype-checks -v --key $B4/cosign.pub -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 $I/tk-04.dsse.json
rec B8b-trust tk-04_wrongkey_reqsig  $V build -p expected_source:github.com/tektoncd/pipeline --skip-buildtype-checks -v --key $B4/cosign.pub --require-signatures -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 $I/tk-04.dsse.json

### Part C ################################################################
# C-gcp: gcloud wrapper as-is, extracted DSSE (base64url as shipped), normalized to std base64
mkdir -p vfout/keys
for k in global.key global-pae-provenanceSigner_1.key; do
  curl -sSfL "https://raw.githubusercontent.com/slsa-framework/slsa-verifier/v2.7.1/verifiers/internal/gcb/keys/materials/$k" -o vfout/keys/gcb_$k
done
sha256sum vfout/keys/* > vfout/keys/SHA256SUMS
b64url2std() { tr '_-' '/+' | awk '{l=length($0)%4; if(l==2)$0=$0"=="; else if(l==3)$0=$0"="; print}'; }
for g in gcp-01:global.key:sha256:1a033b002f89ed2b8ea733162497fb70f1a4049a7f8602d6a33682b4ad9921fd:github.com/laurentsimon/gcb-tests \
         gcp-12:global-pae-provenanceSigner_1.key:sha256:f54a58bc1aac5ea1a25d796ae155dc228b3f0e11d046ae276b39c4bf2f13d8c4:github.com/khalkie/gcb-repo-staging; do
  IFS=: read -r id key alg dig src <<<"$g"
  s=C-$id; f=$I/$id.gcloud.json; K=vfout/keys/gcb_$key
  jq '.provenance_summary.provenance[0].envelope' $f > $W/$id.dsse.b64url.json
  P=$(jq -r .payload $W/$id.dsse.b64url.json | b64url2std); S=$(jq -r '.signatures[0].sig' $W/$id.dsse.b64url.json | b64url2std)
  jq --arg p "$P" --arg s "$S" '.payload=$p | .signatures[0].sig=$s' $W/$id.dsse.b64url.json > $W/$id.dsse.json
  GB=$(claimed_builder $W/$id.dsse.json); note "$id builder.id=$GB keyid=$(jq -r '.signatures[0].keyid' $W/$id.dsse.json)"
  GV="-p expected_source:$src --skip-buildtype-checks -v --subject $alg:$dig"
  rec $s gcloud_wrapper_key_reqsig $V build $GV --key $K --require-signatures -p "trusted_builders:[$GB]" --level 1 $f
  rec $s dsse_b64url_key_reqsig    $V build $GV --key $K --require-signatures -p "trusted_builders:[$GB]" --level 1 $W/$id.dsse.b64url.json
  rec $s dsse_std_nokey            $V build $GV -p "trusted_builders:[$GB]" --level 1 $W/$id.dsse.json
  rec $s dsse_std_key_L1           $V build $GV --key $K -p "trusted_builders:[$GB]" --level 1 $W/$id.dsse.json
  rec $s dsse_std_key_reqsig_L2    $V build $GV --key $K --require-signatures -p "trusted_builders:[$GB]" --level 2 $W/$id.dsse.json
  PG=$(principal $s dsse_std_key_reqsig_L2)
  [ -n "$PG" ] && rec $s dsse_std_key_reqsig_L2_builder $V build $GV --key $K --require-signatures -p "trusted_builders:[$GB]" --builder "$GB=$PG" --level 2 $W/$id.dsse.json
  rec $s dsse_std_key_reqsig_noparams $V build --skip-buildtype-checks -v --key $K --require-signatures $W/$id.dsse.json
done
# C-tk-04: Tekton Chains, Statement v1 + provenance v1, tektoncd release key
T4=$I/tk-04.dsse.json; TV="-p expected_source:github.com/tektoncd/pipeline --skip-buildtype-checks -v --subject sha256:8cf2bd722c977489cc7456e0762dd904a1cd7c259b0bc9cd0d6c46240d8b5faa"
rec C-tk-04 nokey               $V build $TV -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 $T4
rec C-tk-04 key_L1              $V build $TV --key $I/tk-04.tekton.pub -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 $T4
rec C-tk-04 key_reqsig_L2       $V build $TV --key $I/tk-04.tekton.pub --require-signatures -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 2 $T4
PT=$(principal C-tk-04 key_reqsig_L2); [ -n "$PT" ] || PT=$(spki_principal $I/tk-04.tekton.pub); note "tk-04 key principal=$PT"
rec C-tk-04 key_reqsig_L2_builder $V build $TV --key $I/tk-04.tekton.pub --require-signatures -p "trusted_builders:[https://tekton.dev/chains/v2]" --builder "https://tekton.dev/chains/v2=$PT" --level 2 $T4
rec C-tk-04 key_reqsig_L3_builder $V build $TV --key $I/tk-04.tekton.pub --require-signatures -p "trusted_builders:[https://tekton.dev/chains/v2]" --builder "https://tekton.dev/chains/v2=$PT" --level 3 $T4
rec C-tk-04 key_reqsig_noparams   $V build --skip-buildtype-checks -v --key $I/tk-04.tekton.pub --require-signatures $T4
rec C-tk-04 key_reqsig_buildtype  $V build -v --key $I/tk-04.tekton.pub --require-signatures -p expected_source:github.com/tektoncd/pipeline -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 2 $T4
# C-tk-02: Red Hat UBI9 (Konflux / Tekton Chains), Statement v0.1 + provenance v0.2; try Red Hat release key 3
curl -sSfL https://security.access.redhat.com/data/63405576.txt -o vfout/keys/redhat-63405576.txt
sed -n '/-----BEGIN PUBLIC KEY-----/,/-----END PUBLIC KEY-----/p' vfout/keys/redhat-63405576.txt > vfout/keys/redhat-release3.pub
{ echo "redhat release3 SPKI sha256 (b64): $(openssl pkey -pubin -in vfout/keys/redhat-release3.pub -outform DER | openssl dgst -sha256 -binary | base64)";
  echo "tk-02 envelope keyid: $(jq -r '.signatures[0].keyid' $I/tk-02.dsse.json)"; } >> vfout/notes/notes.txt
T2=$I/tk-02.dsse.json; T2SUB=$(payload $T2 | jq -r '.subject[0].digest.sha256')
T2V="-p expected_source:gitlab.com/redhat/rhel/containers/tekton-pipelines --skip-buildtype-checks -v --subject sha256:$T2SUB"
rec C-tk-02 nokey               $V build $T2V -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 $T2
rec C-tk-02 rhkey_L1            $V build $T2V --key vfout/keys/redhat-release3.pub -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 $T2
rec C-tk-02 rhkey_reqsig_L2     $V build $T2V --key vfout/keys/redhat-release3.pub --require-signatures -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 2 $T2
# C-gh-b06: Tekton v0.2 DSSE, key not published
rec C-gh-b06 nokey_reqsig       $V build -p expected_source:$GHL --skip-buildtype-checks -v --require-signatures -p "trusted_builders:[https://tekton.dev/chains/v2]" --level 1 vf/samples/gh-b06/dsse.json
# C-np-01: GitLab signer bound through the registry
cat > $W/np-builders.yaml <<EOF
builders:
  - id: $NPB
    title: html-validate GitLab runner (vf009 test entry)
    signer: sigstore::https://gitlab.com::$NPSAN
    ref: any
  - id: https://gitlab.com/html-validate/html-validate//.gitlab-ci.yml
    title: html-validate GitLab pipeline (issuer form)
    issuer: https://gitlab.com
    sourceRepositoryBound: true
EOF
cp $W/np-builders.yaml vfout/notes/np-builders.yaml
rec C-np-01 builder_flag_L2     $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --builder "$NPB=sigstore::https://gitlab.com::$NPSAN" --level 2 $NP $W/html-validate-11.30.0.tgz
rec C-np-01 builder_flag_L3     $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --builder "$NPB=sigstore::https://gitlab.com::$NPSAN" --level 3 $NP $W/html-validate-11.30.0.tgz
rec C-np-01 builder_issuer_L2   $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --builder "$NPB=https://gitlab.com" --level 2 $NP $W/html-validate-11.30.0.tgz
rec C-np-01 builders_file_L2    $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --builders $W/np-builders.yaml --level 2 $NP $W/html-validate-11.30.0.tgz
rec C-np-01 signer_flag_L2      $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --signer "sigstore::https://gitlab.com::$NPSAN" --level 2 $NP $W/html-validate-11.30.0.tgz
rec C-np-01 wrong_signer_builder_L2 $V build $NV --require-signatures -p "trusted_builders:[$NPB]" --builder "$NPB=sigstore::https://gitlab.com::https://gitlab.com/evil/evil//.gitlab-ci.yml@refs/heads/master" --level 2 $NP $W/html-validate-11.30.0.tgz
rec C-np-01 binding_only_noparams $V build --skip-buildtype-checks -v --require-signatures --builder "$NPB=sigstore::https://gitlab.com::$NPSAN" $NP $W/html-validate-11.30.0.tgz
rec C-np-01 binding_only_level1   $V build --skip-buildtype-checks -v --require-signatures --builder "$NPB=sigstore::https://gitlab.com::$NPSAN" --level 1 $NP $W/html-validate-11.30.0.tgz
# C-harness: Harness SCS DSSE (Statement v0.1 + provenance v1). Inputs come from a repo secret; outputs are scrubbed.
if [ -n "${VF009_HARNESS_B64:-}" ]; then
  mkdir -p $W/h && printf '%s' "$VF009_HARNESS_B64" | base64 -d | tar -xz -C $W/h
  HB=$(claimed_builder $W/h/h-02.dsse.json)
  for h in h-01 h-02; do
    HSRC=$(payload $W/h/$h.dsse.json | jq -r '.predicate.buildDefinition.externalParameters.codeMetadata.repositoryURL' | sed -E 's#^https?://##')
    HV="-p expected_source:$HSRC --skip-buildtype-checks -v"
    rec C-$h nokey                $V build $HV -p "trusted_builders:[$HB]" --level 1 $W/h/$h.dsse.json
    rec C-$h recoveredkey_L1      $V build $HV --key $W/h/recovered.pub -p "trusted_builders:[$HB]" --level 1 $W/h/$h.dsse.json
    rec C-$h recoveredkey_reqsig_L2 $V build $HV --key $W/h/recovered.pub --require-signatures -p "trusted_builders:[$HB]" --level 2 $W/h/$h.dsse.json
    PH=$(principal C-$h recoveredkey_reqsig_L2)
    [ -n "$PH" ] && rec C-$h recoveredkey_reqsig_L3_builder $V build $HV --key $W/h/recovered.pub --require-signatures -p "trusted_builders:[$HB]" --builder "$HB=$PH" --level 3 $W/h/$h.dsse.json
    rec C-$h recoveredkey_reqsig_noparams $V build --skip-buildtype-checks -v --key $W/h/recovered.pub --require-signatures $W/h/$h.dsse.json
  done
  rm -rf $W/h
else
  note "harness: secret VF009_HARNESS_B64 not set; harness cases not run"
fi
# scrub the third party's handle from everything that is uploaded
grep -rli 'lavakush' vfout | xargs -r sed -i -E 's/lavakush07/<handle>/Ig; s/lavakush/<name>/Ig'
echo "remaining handle hits: $(grep -rli 'lavakush' vfout | wc -l)" >> vfout/notes/notes.txt
cp $I/../run.sh vfout/notes/run.sh
