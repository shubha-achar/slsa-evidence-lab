package signature

import rego.v1

# Typical "trusted builder" policy a cosign user writes: GitHub buildType and a
# builder.id that is a workflow of the expected repository.
default allow := false

allow if {
	input.predicateType == "https://slsa.dev/provenance/v1"
	input.predicate.buildDefinition.buildType == "https://actions.github.io/buildtypes/workflow/v1"
	startswith(input.predicate.runDetails.builder.id, "https://github.com/shubha-achar/slsa-evidence-lab/.github/workflows/")
}
