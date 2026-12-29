# attested-only

[![ci](https://github.com/kplaushku/attested-only/actions/workflows/ci.yml/badge.svg)](https://github.com/kplaushku/attested-only/actions/workflows/ci.yml)

Kubernetes admission webhook that admits a container image only if its GitHub build provenance matches the repository,
workflow and branch in the policy.

```
$ kubectl run web --image=nginx:1.29
Error from server (Forbidden): admission webhook "attested-only.kplaushku.github.io" denied the request: nginx:1.29 fails the rule check: the policy has no rule for docker.io/library/nginx
```

## Quick start

The same check is available on the command line and does not need a cluster. Requires Node 22.22.2, 24.15, 26 or later.

```sh
git clone https://github.com/kplaushku/attested-only
cd attested-only
npm ci
node src/cli.ts check --policy examples/policy.yaml \
  ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f \
  ghcr.io/goauthentik/dev-server@sha256:e54d1be436717803a226511be0cc8f7fdf8dce98a164cca3845b9e1d52b58dd8
```

```
admitted  ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f
  workflow    https://github.com/astral-sh/uv/.github/workflows/publish-docker-image.yml@refs/heads/main
  commit      5fa93ac02c84eea0a6dd6eb672562b94d79a75a6
  trigger     workflow_dispatch
  runner      github-hosted
  run         https://github.com/astral-sh/uv/actions/runs/50172925395/attempts/1
refused   ghcr.io/goauthentik/dev-server@sha256:e54d1be436717803a226511be0cc8f7fdf8dce98a164cca3845b9e1d52b58dd8
  ref         the certificate says refs/heads/next, the policy allows refs/heads/main
```

The exit code is 1 if an image is refused and 2 for invalid usage.

`e2e/k3s.sh` installs the webhook on a local cluster (k3s in Docker) and runs the end-to-end checks.

## Policy

```yaml
images:
  - image: ghcr.io/astral-sh/uv
    repository: astral-sh/uv
    workflow: .github/workflows/publish-docker-image.yml
    refs: [refs/heads/main]
    triggers: [workflow_dispatch]
    runners: [github-hosted]
```

All keys are required. `image` and `refs` accept a trailing `*`. Images without a rule and images that are not pinned by
digest are refused. A reusable workflow of another repository is written as
`owner/repository/.github/workflows/file.yml@ref`. See [examples/policy.yaml](examples/policy.yaml).

## Installation

1. Add the namespaces of your network and storage plugins to the selector in
   [deploy/webhook.yaml](deploy/webhook.yaml).

2. Check the images that are already running:

   ```sh
   kubectl get pods -A -o jsonpath="{.items[*].spec['initContainers', 'containers'][*].image}" | tr ' ' '\n' | sort -u |
     xargs node src/cli.ts check --policy policy.yaml
   ```

3. Install the webhook:

   ```sh
   deploy/install.sh ghcr.io/kplaushku/attested-only/webhook@sha256:<digest> policy.yaml
   ```

The webhook fails closed. [docs/outages.md](docs/outages.md) describes what to do in an
outage. A GitHub token is optional and raises the rate limit from 60 to 5,000 requests per hour.

## How it works

The API server sends every new pod and every update that can add an image (`pods`, `pods/ephemeralcontainers`,
`pods/dynamic`). For each image the webhook:

1. finds the matching rule and requires a digest,
2. downloads the provenance for the digest from the GitHub API,
3. verifies certificate chain, transparency log entry and signature with the Sigstore libraries,
4. compares repository, workflow, ref, trigger and runner in the certificate with the rule,
5. checks that the signed statement is SLSA provenance for this digest.

Admissions are cached for 24 hours, refusals for 10 seconds. Every decision is logged as JSON.

The attacks covered by the tests are listed in the [threat model](docs/threat-model.md). The design decisions are in
[docs/decisions](docs/decisions).

## Performance

Response time of the webhook on an Apple M5, without a GitHub token (`node bench/latency.ts`):

| | Requests | Median | p95 | Max |
| --- | ---: | ---: | ---: | ---: |
| Image not in cache | 20 | 667 ms | 741 ms | 1334 ms |
| Image in cache | 2000 | 0.1 ms | 0.1 ms | 1.0 ms |

Most of the first request is spent on two calls to GitHub.

## Limitations

- Supports images attested by GitHub Actions in public repositories on github.com. Private repositories use a separate
  Sigstore instance and are refused.
- Rules match the name of a repository, not its numeric ID.
- For multi-platform images the pod has to reference the digest of the index.
- Existing pods and static pods are not checked.
- Any pod that can reach the service can use up the GitHub rate limit. Restrict access with a network policy.
- Tested on single-node clusters with Kubernetes 1.34, 1.37 and 1.38-rc, not in production.

## Related projects

- [policy-controller](https://docs.sigstore.dev/policy-controller/overview/) is used in the
  [GitHub documentation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/enforce-artifact-attestations)
  for this purpose. It also supports private repositories and resolves tags.
- [Kyverno](https://kyverno.io/docs/policy-types/image-validating-policy/) can check the same certificate fields since
  version 1.20.
- [`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify) verifies a single artifact.

Both controllers read attestations from the registry, this webhook reads them from GitHub.

## License

[MIT](LICENSE)
