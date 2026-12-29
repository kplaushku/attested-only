#!/usr/bin/env bash
# Usage: e2e/k3s.sh [k3s version] [k3s server args...]
set -euo pipefail
cd "$(dirname "$0")/.."

docker buildx version >/dev/null || { echo "building the image needs Docker's buildx plugin" >&2; exit 2; }

name=attested-only-k3s
version=${1:-v1.34.2-k3s1}
docker build --quiet --tag attested-only:e2e . >/dev/null
docker run --detach --name $name --privileged --tmpfs /run --tmpfs /var/run "rancher/k3s:$version" \
  server --disable=traefik,servicelb,metrics-server,local-storage "${@:2}" >/dev/null
trap 'docker rm --force --volumes $name >/dev/null' EXIT

until_ready() {
  until docker exec $name kubectl "$@" >/dev/null 2>&1; do
    [ "$(docker inspect --format '{{.State.Running}}' $name)" = true ] || { docker logs --tail 20 $name >&2; exit 1; }
    sleep 1
  done
}
until_ready wait --for=condition=Ready node --all --timeout=60s
until_ready -n default get serviceaccount default
docker save attested-only:e2e | docker exec -i $name ctr images import - >/dev/null

docker exec $name cat /etc/rancher/k3s/k3s.yaml | docker run --rm -i --name $name-kubectl --network container:$name \
  --volume "$PWD:/repo:ro" --workdir /repo alpine/k8s:1.34.13 \
  bash -c 'cat > /tmp/kubeconfig && apk add --quiet openssl &&
    KUBECONFIG=/tmp/kubeconfig e2e/run.sh docker.io/library/attested-only:e2e'
