#!/usr/bin/env bash
# Kyverno CLI v1.20.0. v1.20 removed legacy ClusterPolicy verifyImages (first attempt, recorded in run 51274827915);
# this uses an ImageValidatingPolicy (policies.kyverno.io/v1, schema from kyverno/api imagevalidating_policy.go).
set -u; source vf/lib.sh; OUT=vfout/kyverno; mkdir -p $OUT
K=bin/kyverno
cat > $OUT/ivpol.yaml <<'EOF'
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata:
  name: slsa-github-builder
spec:
  validationActions: [Deny]
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: [v1]
        operations: [CREATE]
        resources: [pods]
  matchImageReferences:
    - glob: "ghcr.io/shubha-achar/*"
    - glob: "docker.io/library/*"
  attestors:
    - name: gh
      cosign:
        keyless:
          identities:
            - issuer: https://token.actions.githubusercontent.com
              subjectRegExp: '^https://github\.com/shubha-achar/slsa-evidence-lab/.*'
        ctlog:
          url: https://rekor.sigstore.dev
  attestations:
    - name: slsa
      intoto:
        type: https://slsa.dev/provenance/v1
  validations:
    - expression: >-
        images.containers.map(image, verifyAttestationSignatures(image, attestations.slsa, [attestors.gh])).all(e, e > 0)
      message: signed SLSA v1 provenance from a workflow of the lab repo is required
    - expression: >-
        images.containers.map(image, extractPayload(image, attestations.slsa).predicate.buildDefinition.buildType == 'https://actions.github.io/buildtypes/workflow/v1'
          && extractPayload(image, attestations.slsa).predicate.runDetails.builder.id.startsWith('https://github.com/shubha-achar/slsa-evidence-lab/.github/workflows/')).all(e, e)
      message: provenance must name a GitHub workflow builder of the lab repo
EOF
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
  rec $s ivpol $K apply $OUT/ivpol.yaml --resource $OUT/$s/pod.yaml --registry --remove-color --output-format table --detailed-results
  rec $s ivpol_explain $K apply $OUT/ivpol.yaml --resource $OUT/$s/pod.yaml --registry --remove-color --explain
done
