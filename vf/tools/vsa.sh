#!/usr/bin/env bash
# Verify public VSAs with slsa-framework/verifier v0.1.4 "vsa". Inputs re-fetched from their public sources here.
set -u; source vf/lib.sh; OUT=vfout/vsa; mkdir -p $OUT/raw
V=bin/slsa-verifier-new
GH_ISS=https://token.actions.githubusercontent.com
# Google GKE node image VSA (key-signed DSSE) + Google's published key
G='https://raw.githubusercontent.com/GoogleCloudPlatform/gke-vsa/main/gke-node-images%3A238739202978/gke-12716-gke1296000-cos-105-17412-448-12-c-gvisor%3A6432653778800155538.intoto.jsonl'
curl -fsSL "$G" -o $OUT/raw/google-gke.intoto.jsonl
curl -fsSL https://raw.githubusercontent.com/GoogleCloudPlatform/gke-vsa/main/vsa_signing_public_key -o $OUT/raw/google-vsa.pub
GV=https://bcid.corp.google.com/verifier/bcid_package_enforcer/v0.1
rec google content_only $V vsa $OUT/raw/google-gke.intoto.jsonl --verifier $GV --allow-unbound-verifier --level SLSA_BUILD_LEVEL_2
rec google key_required $V vsa $OUT/raw/google-gke.intoto.jsonl --key $OUT/raw/google-vsa.pub --require-signatures --verifier $GV --allow-unbound-verifier --level SLSA_BUILD_LEVEL_2
rec google key_L3 $V vsa $OUT/raw/google-gke.intoto.jsonl --key $OUT/raw/google-vsa.pub --require-signatures --verifier $GV --allow-unbound-verifier --level SLSA_BUILD_LEVEL_3
# slsa-framework/source-tool and policylabs/ampel: source-track VSAs stored in git notes
note() { # repo commit outfile
  git fetch -q "https://github.com/$1" "refs/notes/commits:refs/notes/vf-$(echo $1 | tr / -)" && git notes --ref "vf-$(echo $1 | tr / -)" show "$2" > "$3"
}
note slsa-framework/source-tool 01eb2695524b78e56fcf14cf97f411f951cf760f $OUT/raw/source-tool.note.jsonl
note policylabs/ampel af06468eb47c7e867294967d1a94a31bca7ab1c6 $OUT/raw/ampel.note.jsonl
for x in source-tool ampel; do
  while IFS= read -r line; do
    pt=$(echo "$line" | jq -r '.dsseEnvelope.payload' | base64 -d | jq -r .predicateType)
    [ "$pt" = "https://slsa.dev/verification_summary/v1" ] && echo "$line" > $OUT/raw/$x.vsa.sigstore.json
  done < $OUT/raw/$x.note.jsonl
done
ST_SIGNER="sigstore::$GH_ISS::https://github.com/slsa-framework/source-actions/.github/workflows/compute_slsa_source.yml@refs/heads/main"
rec source-tool bound $V vsa $OUT/raw/source-tool.vsa.sigstore.json --verifier "https://github.com/slsa-framework/source-actions=$ST_SIGNER" --level SLSA_SOURCE_LEVEL_3 --subject gitCommit:01eb2695524b78e56fcf14cf97f411f951cf760f
rec source-tool wrong_signer $V vsa $OUT/raw/source-tool.vsa.sigstore.json --verifier "https://github.com/slsa-framework/source-actions=sigstore::$GH_ISS::https://github.com/shubha-achar/slsa-evidence-lab/.github/workflows/x.yml@refs/heads/main" --level SLSA_SOURCE_LEVEL_3
AM_SIGNER="sigstore(identityMatch=regex)::$GH_ISS::^https://github\.com/slsa-framework/actions/\.github/workflows/compute_slsa_source\.yml@.*$"
rec ampel bound $V vsa $OUT/raw/ampel.vsa.sigstore.json --verifier "https://github.com/slsa-framework/actions=$AM_SIGNER" --level SLSA_SOURCE_LEVEL_3 --subject gitCommit:af06468eb47c7e867294967d1a94a31bca7ab1c6
# GitLab components/slsa VSA (keyless, gitlab.com); lab copy of a public components/slsa job output
GL=vf/samples/vsa-gitlab/runner_components-slsa_main.verification_summary.json.bundle
rec gitlab bound $V vsa $GL --verifier "https://gitlab.com/components/slsa=sigstore::https://gitlab.com::https://gitlab.com/components/slsa//.gitlab-ci.yml@refs/heads/main" --level SLSA_BUILD_LEVEL_1
rec gitlab content_only $V vsa $GL --verifier https://gitlab.com/components/slsa --allow-unbound-verifier --level SLSA_BUILD_LEVEL_1
