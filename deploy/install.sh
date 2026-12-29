#!/usr/bin/env bash
# Usage: deploy/install.sh <image@sha256:...> <policy.yaml>
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: deploy/install.sh <image@sha256:...> <policy.yaml>" >&2
  exit 2
fi
for tool in kubectl openssl; do
  command -v $tool >/dev/null || { echo "deploy/install.sh needs $tool" >&2; exit 2; }
done
IMAGE=$1
[[ $IMAGE == *@sha256:* ]] || echo "warning: $IMAGE is not pinned by digest, so nobody can say what will run" >&2
policy=$(realpath "$2")
cd "$(dirname "$0")"

apply() { sed -e "s|\$IMAGE|$IMAGE|" -e "s|\$POLICY_HASH|${POLICY_HASH:-}|" -e "s|\$CA_BUNDLE|${CA_BUNDLE:-}|" "$1" | kubectl apply -f -; }

namespace=attested-only
kubectl create namespace $namespace --dry-run=client -o yaml | kubectl apply -f -

# self-signed, trusted only through the caBundle of the webhook
if ! kubectl -n $namespace get secret tls >/dev/null 2>&1; then
  files=$(mktemp -d)
  trap 'rm -rf "$files"' EXIT
  output=$(openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=attested-only" \
    -addext "subjectAltName=DNS:attested-only.$namespace.svc" -keyout "$files/tls.key" -out "$files/tls.crt" 2>&1) ||
    { echo "$output" >&2; exit 1; }
  kubectl -n $namespace create secret tls tls --cert "$files/tls.crt" --key "$files/tls.key"
fi

kubectl -n $namespace create configmap policy --from-file=policy.yaml="$policy" --dry-run=client -o yaml | kubectl apply -f -
POLICY_HASH=$(openssl dgst -sha256 -r "$policy" | cut -c1-16) apply gate.yaml
kubectl -n $namespace rollout status deployment/attested-only --timeout=120s

# wait for the old pods, they still use the previous policy
stopping='{.items[?(@.metadata.deletionTimestamp)].metadata.name}'
while [ -n "$(kubectl -n $namespace get pods -l app=attested-only -o jsonpath="$stopping")" ]; do sleep 1; done

CA_BUNDLE=$(kubectl -n $namespace get secret tls -o jsonpath='{.data.tls\.crt}') apply webhook.yaml

# wait until the API server can reach the webhook
for _ in $(seq 60); do
  answer=$(kubectl run attested-only-probe --image=probe --dry-run=server 2>&1) || true
  [[ $answer == *'failed calling webhook'* ]] || exit 0
  sleep 1
done
echo "the gate runs, but the API server does not reach it: $answer" >&2
exit 1
