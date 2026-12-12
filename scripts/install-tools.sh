#!/usr/bin/env bash
# Install the pinned tools (root, x86_64 Ubuntu). Release files are checked against the publisher's checksums.
# Docker, git and Python 3 must already be installed. Falco: see falco/build/ or the official packages.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
K3S=v1.34.9+k3s1; TRIVY=0.77.0; KB=0.17.0; GL=8.24.3; REG=3.0.0
apt-get update -q && apt-get install -y -q curl jq openssl git python3-pip python3-venv
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT; cd "$T"
G=https://github.com
get() { curl -fsSL --retry 3 -o "${2:-$(basename "$1")}" "$1"; }
verify() { grep -E "  $2\$" "$1" | sha256sum -c -; }

get "$G/k3s-io/k3s/releases/download/${K3S/+/%2B}/k3s" k3s
get "$G/k3s-io/k3s/releases/download/${K3S/+/%2B}/k3s-airgap-images-amd64.tar.zst"
get "$G/k3s-io/k3s/releases/download/${K3S/+/%2B}/sha256sum-amd64.txt"
verify sha256sum-amd64.txt k3s; verify sha256sum-amd64.txt k3s-airgap-images-amd64.tar.zst
get "$G/aquasecurity/trivy/releases/download/v$TRIVY/trivy_${TRIVY}_Linux-64bit.tar.gz"
get "$G/aquasecurity/trivy/releases/download/v$TRIVY/trivy_${TRIVY}_checksums.txt"
verify "trivy_${TRIVY}_checksums.txt" "trivy_${TRIVY}_Linux-64bit.tar.gz"
get "$G/aquasecurity/kube-bench/releases/download/v$KB/kube-bench_${KB}_linux_amd64.tar.gz"
get "$G/aquasecurity/kube-bench/releases/download/v$KB/kube-bench_${KB}_checksums.txt"
verify "kube-bench_${KB}_checksums.txt" "kube-bench_${KB}_linux_amd64.tar.gz"
get "$G/gitleaks/gitleaks/releases/download/v$GL/gitleaks_${GL}_linux_x64.tar.gz"
get "$G/gitleaks/gitleaks/releases/download/v$GL/gitleaks_${GL}_checksums.txt"
verify "gitleaks_${GL}_checksums.txt" "gitleaks_${GL}_linux_x64.tar.gz"
get "$G/distribution/distribution/releases/download/v$REG/registry_${REG}_linux_amd64.tar.gz"
get "$G/distribution/distribution/releases/download/v$REG/registry_${REG}_linux_amd64.tar.gz.sha256" registry.sha256
[ "$(awk '{print $1}' registry.sha256)" = "$(sha256sum "registry_${REG}_linux_amd64.tar.gz" | awk '{print $1}')" ]

tar -xzf "trivy_${TRIVY}_Linux-64bit.tar.gz" trivy
tar -xzf "kube-bench_${KB}_linux_amd64.tar.gz"
tar -xzf "gitleaks_${GL}_linux_x64.tar.gz" gitleaks
tar -xzf "registry_${REG}_linux_amd64.tar.gz" registry
install -m755 k3s trivy kube-bench gitleaks registry /usr/local/bin/
[ -e /usr/local/bin/kubectl ] || [ -L /usr/local/bin/kubectl ] || ln -s k3s /usr/local/bin/kubectl
mkdir -p /etc/kube-bench /var/lib/rancher/k3s/agent/images
cp -r cfg /etc/kube-bench/
cp k3s-airgap-images-amd64.tar.zst /var/lib/rancher/k3s/agent/images/
TOOLS_VENV=/opt/devsecops-security-tools
python3 -m venv "$TOOLS_VENV"
"$TOOLS_VENV/bin/python" -m pip install --disable-pip-version-check semgrep==1.188.0 pip-audit==2.10.1 pip-tools
for tool in semgrep pip-audit pip-compile pip-sync; do
  target="/usr/local/bin/$tool"
  if [ -L "$target" ] && [ "$(readlink "$target")" = "$TOOLS_VENV/bin/$tool" ]; then
    continue
  fi
  if [ -e "$target" ] || [ -L "$target" ]; then
    echo "refusing to replace existing $target" >&2
    exit 1
  fi
  ln -s "$TOOLS_VENV/bin/$tool" "$target"
done
echo "tools installed"
