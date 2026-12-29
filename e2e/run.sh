#!/usr/bin/env bash
# Usage: e2e/run.sh <image>
set -uo pipefail
cd "$(dirname "$0")/.."

uv=ghcr.io/astral-sh/uv:0.14.0-alpine@sha256:790caf542e4feafeaf2e0bfcd0167d41ab8ce2931b6f9e5aa7c600387555752c
main_branch=ghcr.io/goauthentik/dev-server@sha256:472a3ef20895f64de5fa07ae62c201332ceb5a6ef319acb3512e1f14a146ae49
other_branch=ghcr.io/goauthentik/dev-server@sha256:e54d1be436717803a226511be0cc8f7fdf8dce98a164cca3845b9e1d52b58dd8
never_attested=ghcr.io/astral-sh/uv:0.5.0@sha256:0e0fb77970aceaa106c1fee7103ec3e4885f6c4289e32a596123af06d2e9db9d
failures=0

show() {
  local argument line=
  for argument in "${@:2}"; do
    [[ $argument == *' '* ]] && argument="'$argument'"
    line+=" $argument"
  done
  printf '\n%s\n  $ kubectl%s\n' "$1" "$line"
}

# expect_admitted <what> <kubectl arguments...>
expect_admitted() {
  show "$@"
  local output
  if output=$(kubectl "${@:2}" 2>&1); then sed 's/^/  /' <<< "$output"; else fail "should be admitted: $output"; fi
}

# expect_refused <what> <text the user must see> <kubectl arguments...>
expect_refused() {
  show "$1" "${@:3}"
  local output
  if output=$(kubectl "${@:3}" 2>&1); then fail "should be refused: $output"; return; fi
  sed 's/^/  /' <<< "$output"
  grep -qF -- "$2" <<< "$output" || fail "the message does not contain: $2"
}

fail() { failures=$((failures + 1)); printf '  FAILED: %s\n' "$1"; }

deploy/install.sh "$1" examples/policy.yaml || exit 1

expect_admitted 'An image built by the release workflow of uv' \
  run uv --image="$uv" --command -- sh -c 'uv --version; exec sleep 3600'
kubectl wait pod/uv --for=condition=Ready --timeout=90s >/dev/null || fail 'the admitted pod does not run'
echo "  it runs and prints: $(kubectl logs uv)"

expect_refused 'An ordinary image' 'nginx:1.29 fails the rule check: the policy has no rule for docker.io/library/nginx' \
  run web --image=nginx:1.29
expect_refused 'The right image, but by tag' 'pin the image as ghcr.io/astral-sh/uv@sha256:...' \
  run uv-tag --image=ghcr.io/astral-sh/uv:latest
expect_refused 'An image of uv from before it was attested' 'GitHub has no build provenance from astral-sh/uv' \
  run uv-old --image="$never_attested"
expect_refused 'An image built from another branch' 'the certificate says refs/heads/next, the policy allows refs/heads/main' \
  run authentik --image="$other_branch"
expect_refused 'A good container with an ordinary init container' 'busybox:1.37 fails the rule check' apply -f - <<END
{apiVersion: v1, kind: Pod, metadata: {name: hidden}, spec: {
  initContainers: [{name: setup, image: busybox:1.37}], containers: [{name: uv, image: "$uv"}]}}
END
if [ "$(kubectl version -o json | sed -n '/serverVersion/,$ s/.*"minor": "\([0-9]*\).*/\1/p')" -ge 36 ]; then
  expect_refused 'An ordinary image mounted as a volume' 'busybox:1.37 fails the rule check' apply -f - <<END
{apiVersion: v1, kind: Pod, metadata: {name: hidden}, spec: {
  containers: [{name: uv, image: "$uv"}], volumes: [{name: tools, image: {reference: busybox:1.37}}]}}
END
fi
expect_refused 'Another image for the running pod' 'busybox fails the rule check' set image pod/uv uv=busybox
expect_refused 'A debug container in the running pod' 'busybox fails the rule check' debug uv --image=busybox -- true
if kubectl get --raw /api/v1 | grep -q '"pods/dynamic"'; then
  expect_refused 'One more container in the running pod' 'busybox fails the rule check' \
    patch pod uv --subresource dynamic --patch '{"spec": {"containers": [{"name": "more", "image": "busybox"}]}}'
fi
expect_admitted 'A label for the running pod' label pod uv checked=yes
expect_admitted 'An ordinary image in a namespace the cluster needs to start' \
  -n kube-system run web --image=nginx:1.29 --dry-run=server

expect_admitted 'A Deployment with an ordinary image is created, but its pods are not' create deployment web --image=nginx:1.29
for _ in $(seq 30); do
  reason=$(kubectl get deployment web -o jsonpath='{.status.conditions[?(@.type=="ReplicaFailure")].message}')
  [ -n "$reason" ] && break
  sleep 1
done
echo "  its ReplicaFailure condition says: $reason"
grep -qF 'nginx:1.29 fails the rule check' <<< "$reason" || fail 'the reason is not in the status of the Deployment'
[ -z "$(kubectl get pods -l app=web -o name)" ] || fail 'the Deployment has pods'

printf '\nThe rule for uv is taken out of the policy while pods of authentik are created all the time\n'
policy=$(mktemp)
sed '/image: ghcr.io\/astral-sh\/uv$/,/^$/d' examples/policy.yaml > "$policy"
deploy/install.sh "$1" "$policy" >/dev/null &
created=0
while kill -0 $! 2>/dev/null; do
  output=$(kubectl run authentik --image="$main_branch" --dry-run=server 2>&1) || fail "refused during the update: $output"
  created=$((created + 1))
done
wait $! || fail 'the new policy was not installed'
echo "  $created pods asked for during the update, checks that failed so far: $failures"
expect_refused 'An image that was admitted before' 'the policy has no rule for ghcr.io/astral-sh/uv' run uv-gone --image="$uv"

printf '\nThe gate is down\n'
kubectl -n attested-only scale deployment/attested-only --replicas=0 >/dev/null
kubectl -n attested-only wait pod -l app=attested-only --for=delete --timeout=60s >/dev/null
expect_refused 'Even a good image is refused' 'failed calling webhook "attested-only.kplaushku.github.io"' \
  run authentik --image="$main_branch" --dry-run=server
expect_admitted 'The excluded namespaces still work, so the cluster can heal' \
  -n kube-system run web --image=nginx:1.29 --dry-run=server

deploy/install.sh "$1" examples/policy.yaml >/dev/null || fail 'the gate did not come back'
expect_admitted 'The gate is back, with the first policy' run uv-again --image="$uv" --dry-run=server

printf '\nThe audit log has one line per decision, for example\n'
kubectl -n attested-only logs -l app=attested-only --tail=-1 | grep -m1 '"uid"' | sed 's/^/  /'

printf '\n%s\n' "$([ $failures -eq 0 ] && echo 'All checks passed.' || echo "Checks that failed: $failures")"
exit $((failures > 0))
