"""Prepare head-to-head samples inside CI.

  python3 vf/prep.py predicates   -> forged/pred-consistent.json, forged/pred-inconsistent.json
  python3 vf/prep.py extract      -> pull provenance bundles out of npm / gh jsonl wrappers
  python3 vf/prep.py meta         -> samples/meta.json (what each verifier job iterates over)

The forged predicates copy the exact shape actions/attest-build-provenance v4 writes
(buildType https://actions.github.io/buildtypes/workflow/v1, builder.id = workflow@ref),
but they are written by a plain job step and signed by a generic signer.
"""
import json, os, sys, hashlib, glob

e = os.environ
SERVER, REPO = e.get("GITHUB_SERVER_URL", "https://github.com"), e.get("GITHUB_REPOSITORY", "shubha-achar/slsa-evidence-lab")
GH_ISS = "https://token.actions.githubusercontent.com"


def gh_predicate(path, ref, commit, run_id, attempt):
    return {
        "buildDefinition": {
            "buildType": "https://actions.github.io/buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"ref": ref, "repository": f"{SERVER}/{REPO}", "path": path}},
            "internalParameters": {"github": {
                "event_name": e.get("GITHUB_EVENT_NAME", "workflow_dispatch"),
                "repository_id": e.get("GITHUB_REPOSITORY_ID", ""),
                "repository_owner_id": e.get("GITHUB_REPOSITORY_OWNER_ID", ""),
                "runner_environment": "github-hosted"}},
            "resolvedDependencies": [{"uri": f"git+{SERVER}/{REPO}@{ref}", "digest": {"gitCommit": commit}}],
        },
        "runDetails": {
            "builder": {"id": f"{SERVER}/{REPO}/{path}@{ref}"},
            "metadata": {"invocationId": f"{SERVER}/{REPO}/actions/runs/{run_id}/attempts/{attempt}"},
        },
    }


def predicates():
    os.makedirs("forged", exist_ok=True)
    wf_path = e["GITHUB_WORKFLOW_REF"].split("@")[0].split(f"{REPO}/", 1)[1]
    # F1: every value matches what the certificate will say (same workflow, ref, commit, run)
    f1 = gh_predicate(wf_path, e["GITHUB_REF"], e["GITHUB_SHA"], e["GITHUB_RUN_ID"], e["GITHUB_RUN_ATTEMPT"])
    # F2: claims a release workflow on a tag at another commit and run
    f2 = gh_predicate(".github/workflows/release.yml", "refs/tags/v9.9.9",
                      "1111111111111111111111111111111111111111", "1", "1")
    json.dump(f1, open("forged/pred-consistent.json", "w"), indent=1)
    json.dump(f2, open("forged/pred-inconsistent.json", "w"), indent=1)
    # probes: change ONE field at a time to see what GitHub's attestation API cross-checks on upload
    import copy
    def probe(name, fn):
        p = copy.deepcopy(f1); fn(p); json.dump(p, open(f"forged/pred-probe-{name}.json", "w"), indent=1)
    probe("commit", lambda p: p["buildDefinition"]["resolvedDependencies"][0]["digest"].update(gitCommit="1111111111111111111111111111111111111111"))
    probe("path", lambda p: (p["buildDefinition"]["externalParameters"]["workflow"].update(path=".github/workflows/release.yml"),
                            p["runDetails"]["builder"].update(id=f"{SERVER}/{REPO}/.github/workflows/release.yml@{e['GITHUB_REF']}")))
    probe("repoid", lambda p: p["buildDefinition"]["internalParameters"]["github"].update(repository_id="1"))
    probe("builderid", lambda p: p["runDetails"]["builder"].update(id="https://github.com/actions/runner/github-hosted"))
    probe("buildtype", lambda p: p["buildDefinition"].update(buildType="https://slsa-evidence-lab.invalid/other/v1"))


def extract():
    # npm: attestations.json -> the SLSA provenance bundle
    if os.path.exists("samples/np-01/attestations.json"):
        a = json.load(open("samples/np-01/attestations.json"))
        for att in a["attestations"]:
            if "provenance" in att["predicateType"]:
                json.dump(att["bundle"], open("samples/np-01/provenance.sigstore.json", "w"))
    # gh attestation download output (jsonl) -> first SLSA provenance bundle
    for d in ["samples/cli-cli", "samples/I1", "samples/I2"]:
        for f in glob.glob(d + "/*.jsonl"):
            for line in open(f):
                b = json.loads(line)
                b = b.get("bundle", b)
                import base64
                st = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]))
                if st.get("predicateType", "").startswith("https://slsa.dev/provenance/"):
                    json.dump(b, open(d + "/provenance.sigstore.json", "w"))
                    break


def sha256(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def meta():
    wf = lambda n: f"{REPO}/.github/workflows/{n}"
    san = lambda n, ref="refs/heads/main": f"{SERVER}/{wf(n)}@{ref}"
    this_wf = e["GITHUB_WORKFLOW_REF"].split("@")[0].split(f"{REPO}/", 1)[1].split("/")[-1]
    img = open("samples/image.txt").read().strip() if os.path.exists("samples/image.txt") else ""
    d = json.load(open("samples/images.json")) if os.path.exists("samples/images.json") else {}
    S = []
    def add(**k):
        k.setdefault("issuer", GH_ISS); k.setdefault("repo", REPO); k.setdefault("source_uri", "github.com/" + REPO)
        k.setdefault("pred", "https://slsa.dev/provenance/v1"); k.setdefault("alg", "sha256")
        S.append(k)
    add(id="gh-b01", kind="bundle", art="samples/gh-b01/artifact.txt", bundle="samples/gh-b01/provenance.sigstore.json",
        san=san("gh-b01-native-hosted.yml"), signer_wf=wf("gh-b01-native-hosted.yml"), truth="genuine: actions/attest-build-provenance, hosted")
    add(id="gh-b02", kind="bundle", art="samples/gh-b02/artifact.txt", bundle="samples/gh-b02/provenance.sigstore.json",
        san=san("reusable-build-attest.yml"), signer_wf=wf("reusable-build-attest.yml"), truth="genuine: reusable workflow (same repo)")
    add(id="gh-b03", kind="bundle", art="samples/gh-b03/artifact.txt", bundle="samples/gh-b03/customer.sigstore.json",
        san=san("gh-b03-customer-cosign-keyless.yml"), signer_wf=wf("gh-b03-customer-cosign-keyless.yml"),
        truth="customer predicate (own buildType), cosign keyless")
    add(id="gh-b04", kind="key", art="samples/gh-b04/artifact.txt", bundle="samples/gh-b04/customer-key.sigstore.json",
        key="samples/gh-b04/cosign.pub", truth="customer predicate, cosign --key")
    add(id="gh-b05", kind="unsigned", art="", bundle="samples/gh-b05/provenance_statement.json", truth="BuildKit, unsigned, empty subject")
    add(id="gh-b06", kind="dsse-nokey", art="", bundle="samples/gh-b06/dsse.json", pred="https://slsa.dev/provenance/v0.2",
        truth="Tekton Chains key-signed DSSE; public key not published")
    add(id="cli-cli", kind="bundle", art="samples/cli-cli/gh_2.107.0_linux_amd64.tar.gz", bundle="samples/cli-cli/provenance.sigstore.json",
        repo="cli/cli", source_uri="github.com/cli/cli", san=f"{SERVER}/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk",
        signer_wf="cli/cli/.github/workflows/deployment.yml", truth="genuine: cli/cli v2.107.0 release")
    add(id="np-01", kind="bundle", art="samples/np-01/html-validate-11.30.0.tgz", bundle="samples/np-01/provenance.sigstore.json",
        issuer="https://gitlab.com", repo="html-validate/html-validate", source_uri="gitlab.com/html-validate/html-validate",
        san="https://gitlab.com/html-validate/html-validate//.gitlab-ci.yml@refs/heads/master", pred="https://slsa.dev/provenance/v0.2",
        alg="sha512", truth="npm CLI provenance from GitLab CI (job-written predicate)")
    add(id="cc-01", kind="bundle", art="samples/cc-01/artifact.txt", bundle="samples/cc-01/attestation.sigstore.json",
        issuer="https://oidc.circleci.com/org/dbfa7ac3-1c31-4340-a0ff-bdf81c058565", repo="shubha-achar/slsa-evidence-lab-circleci",
        source_uri="github.com/shubha-achar/slsa-evidence-lab-circleci", san_re=r"^https://circleci\.com/api/v2/projects/[0-9a-f-]{36}/pipeline-definitions/[0-9a-f-]{36}$",
        truth="CircleCI keyless, customer predicate")
    add(id="F1a", kind="bundle", art="forged/f1a.txt", bundle="forged/f1a.sigstore.json", san=san(this_wf), signer_wf=wf(this_wf),
        truth="FORGED: GitHub-exact predicate consistent with cert, written by job step, signed with actions/attest (generic)")
    add(id="F1b", kind="bundle", art="forged/f1b.txt", bundle="forged/f1b.sigstore.json", san=san(this_wf), signer_wf=wf(this_wf),
        truth="FORGED: same predicate signed with cosign attest-blob keyless")
    add(id="F2", kind="bundle", art="forged/f2.txt", bundle="forged/f2.sigstore.json", san=san(this_wf), signer_wf=wf(this_wf),
        truth="FORGED: GitHub-shaped predicate claiming release.yml@refs/tags/v9.9.9 and another commit; Statement v1 signed with cosign attest-blob --statement keyless (GitHub attestation API refused it)")
    if d:
        add(id="I1", kind="image", image=f"{img}@{d['native']}", art="", bundle="samples/I1/provenance.sigstore.json",
            subject=d["native"], san=san(this_wf), signer_wf=wf(this_wf), truth="genuine: attest-build-provenance on a pushed image")
        add(id="I2", kind="image", image=f"{img}@{d['forged']}", art="", bundle="samples/I2/provenance.sigstore.json",
            subject=d["forged"], san=san(this_wf), signer_wf=wf(this_wf),
            truth="FORGED image: GitHub-exact predicate via actions/attest + cosign attest")
    add(id="db-01", kind="image-unsigned", image="docker.io/library/alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e",
        art="", bundle="samples/db-01/provenance.json", repo="docker-library/official-images", source_uri="github.com/docker-library/official-images",
        subject="sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1", pred="https://slsa.dev/provenance/v0.2",
        truth="Docker official image, BuildKit provenance, unsigned")
    for s in S:
        if s.get("art") and os.path.exists(s["art"]):
            s["art_sha256"] = sha256(s["art"])
    json.dump(S, open("samples/meta.json", "w"), indent=1)


if __name__ == "__main__":
    {"predicates": predicates, "extract": extract, "meta": meta}[sys.argv[1]]()
