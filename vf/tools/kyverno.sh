#!/usr/bin/env bash
# Kyverno CLI v1.20.0, verifyImages attestation policy, applied offline to a Pod manifest (registry access on).
set -u; source vf/lib.sh; OUT=vfout/kyverno; mkdir -p $OUT
K=bin/kyverno
for t in Cosign SigstoreBundle; do
cat > $OUT/policy-$t.yaml <<EOF
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: slsa-github-builder-$(echo $t | tr A-Z a-z)
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
    - name: slsa-provenance
      match:
        any:
          - resources:
              kinds: [Pod]
      verifyImages:
        - imageReferences: ["*"]
          type: $t
          required: false
          verifyDigest: false
          mutateDigest: false
          attestations:
            - type: https://slsa.dev/provenance/v1
              attestors:
                - entries:
                    - keyless:
                        issuer: https://token.actions.githubusercontent.com
                        subjectRegExp: "^https://github\\\\.com/shubha-achar/slsa-evidence-lab/.*"
                        rekor:
                          url: https://rekor.sigstore.dev
              conditions:
                - all:
                    - key: "{{ buildDefinition.buildType }}"
                      operator: Equals
                      value: https://actions.github.io/buildtypes/workflow/v1
                    - key: "{{ runDetails.builder.id }}"
                      operator: Equals
                      value: "https://github.com/shubha-achar/slsa-evidence-lab/.github/workflows/*"
EOF
done
for s in $(jq -r '.[] | select(.kind|test("image")) | .id' samples/meta.json); do
  img=$(m $s image); mkdir -p $OUT/$s
  cat > $OUT/$s/pod.yaml <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: vf-$(echo $s | tr A-Z a-z)
  namespace: default
spec:
  containers:
    - name: c
      image: $img
EOF
  for t in Cosign SigstoreBundle; do
    rec $s apply_$t $K apply $OUT/policy-$t.yaml --resource $OUT/$s/pod.yaml --registry --detailed-results --remove-color
  done
done
