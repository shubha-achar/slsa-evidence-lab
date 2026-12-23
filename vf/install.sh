#!/usr/bin/env bash
# Install pinned verifier binaries into ./bin, each checked against a pinned sha256
# (the digest GitHub's release API reports for the asset, captured 2026-12-23).
# Usage: vf/install.sh tool [tool...]   (needs GH_TOKEN for gh release download)
set -euo pipefail
mkdir -p bin dl vfout
LOG=vfout/install.log
get() { # repo tag asset sha256
  local repo=$1 tag=$2 asset=$3 sum=$4
  (cd dl && gh release download "$tag" -R "$repo" -p "$asset" --clobber)
  echo "$sum  dl/$asset" | sha256sum -c - | tee -a "$LOG"
  echo "$repo $tag $asset sha256:$sum" >> "$LOG"
}
for t in "$@"; do
  case $t in
    cosign) get sigstore/cosign v3.1.7 cosign-linux-amd64 51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
            install -m755 dl/cosign-linux-amd64 bin/cosign ;;
    slsa-verifier-legacy) get slsa-framework/slsa-verifier v2.7.1 slsa-verifier-linux-amd64 946dbec729094195e88ef78e1734324a27869f03e2c6bd2f61cbc06bd5350339
            install -m755 dl/slsa-verifier-linux-amd64 bin/slsa-verifier-legacy ;;
    slsa-verifier-new) get slsa-framework/verifier v0.1.4 slsa-verifier-v0.1.4-linux-amd64 d470ec5a9e4909ab6c27bc51c53e878241d688753711870225d8af2b13bfd49c
            install -m755 dl/slsa-verifier-v0.1.4-linux-amd64 bin/slsa-verifier-new ;;
    ampel)  get policylabs/ampel v1.5.0 ampel-v1.5.0-linux-amd64 cd8390e7bb2ec899637f9d20d5e3b7200967f476c46b3d1c1bd727337a95063b
            install -m755 dl/ampel-v1.5.0-linux-amd64 bin/ampel ;;
    ec)     get conforma/cli v0.10.99 ec_linux_amd64 eb6c4d26ca84b7624570f8e35c95e2d2c2cab1ecc15b33699f957d9cd26ac164
            install -m755 dl/ec_linux_amd64 bin/ec ;;
    kyverno) get kyverno/kyverno v1.20.0 kyverno-cli_v1.20.0_linux_x86_64.tar.gz 06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2
            mkdir -p dl/kyverno && tar -xzf dl/kyverno-cli_v1.20.0_linux_x86_64.tar.gz -C dl/kyverno && install -m755 dl/kyverno/kyverno bin/kyverno ;;
    witness) get in-toto/witness v0.12.0 witness_0.12.0_linux_amd64.tar.gz 543d05898731fe5b9c176443ec596a0242bd27f0b327d73aff60f6f7398b7dd0
            mkdir -p dl/witness && tar -xzf dl/witness_0.12.0_linux_amd64.tar.gz -C dl/witness && install -m755 dl/witness/witness bin/witness ;;
    guac)   get guacsec/guac v1.1.0 guacone-linux-amd64 fb929dfb5a96dc3e5d8c6af52806f565c465662e5de3af42926b886bac1675d2
            install -m755 dl/guacone-linux-amd64 bin/guacone ;;
    *) echo "unknown tool $t"; exit 2 ;;
  esac
done
echo "gh: $(gh --version | head -1)" >> "$LOG"
