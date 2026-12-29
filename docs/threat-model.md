# Threat model

Attacks that the webhook has to refuse. Each row is a test in [test/attacks.test.ts](../test/attacks.test.ts). Rows marked
"real" use attestations of public projects, the others modify one of them or the pod.

| Attack | Refused by | How the test performs it |
|---|---|---|
| An image nobody attested | `attestation` | GitHub answers 404 for the digest |
| An image referenced by tag | `digest` | `ghcr.io/astral-sh/uv:latest` |
| An image the policy does not mention | `rule` | `nginx`, pinned by digest |
| The attestation of another image | `subject` | uv's real attestation, returned for a different digest |
| A valid attestation from another repository | `repository` | authentik's real attestation, for an image that must come from uv |
| The right repository, another workflow file | `workflow` | real: uv attests its release files from `release.yml` |
| The right repository, a workflow of another one | `workflow` | real: evergreen is released by a workflow that several projects share |
| The right shared workflow at another version | `workflow` | the same image, under a rule that pins the shared workflow to its previous commit |
| The right workflow, another branch | `ref` | real: authentik builds `next` with the workflow that builds `main` |
| A pull request build | `ref` | real: an authentik pull request, same workflow again |
| A pull request event that reports the main branch | `trigger` | real: code-server attests files from `pull_request_target` |
| A self-hosted runner | `runner` | real: newt 1.23.0 |
| A signed statement that is not provenance | `predicate` | real: a release note coder signs for the same image, with the same workflow |
| A changed statement | `signature` | the digest inside the signed payload is replaced |
| The right claims from another certificate authority | `signature` | uv's certificate is copied field by field and issued by a made-up authority |
| A log entry borrowed from another attestation | `signature` | the entry is replaced with a valid one from the same repository |
| No transparency log entry | `signature` | the entry is removed |
| A log entry that does not prove its time | `signature` | the log's signature over the time is removed, and the certificate has long expired |
| A forged signing time | `signature` | the time in the log entry is moved by one minute, still inside the validity of the certificate |
| A signature made after the certificate expired | `signature` | the time in the log entry is moved by one hour; these certificates live ten minutes |
| GitHub cannot be reached | `lookup` | the connection fails |
| The GitHub rate limit is used up | `lookup` | GitHub answers 403 with no requests remaining |
| GitHub does not answer | `lookup` | the connection stays open until the deadline |
| An init container nobody attested | `attestation` | next to a container that is fine |
| A sidecar nobody attested | `attestation` | next to a container that is fine |
| An image mounted as a volume | `attestation` | a volume of type `image` next to a container that is fine |
| An ephemeral container in a running pod | `attestation` | the update `kubectl debug` sends to `pods/ephemeralcontainers` |
| A container added to a running pod | `attestation` | an update of `pods/dynamic`, new in Kubernetes 1.38 |
| Another image for a running container | `attestation` | the update `kubectl set image` sends for a pod |
| A pod that says it is in an exempt namespace | `attestation` | its metadata says `kube-system`, the request says `default` |
| An admitted digest under the name of another image | `repository` | uv's digest as authentik's image, in the same pod as uv |
| A pod that names thousands of images | `pod` | 15,000 different digests, enough to use up the memory of the gate and the GitHub limit |
| A review of something that is not a pod | `pod` | a Deployment, because the webhook was registered for the wrong resource |
| A review that is cut short | `400` | half of a JSON document |
| A small review that needs a lot of memory | `413` | 6 MB of nested brackets, which would take 500 MB once parsed |
| A review that is too large | `413` | 8 MB of JSON |

Out of scope: malicious code in the trusted branch, vulnerabilities in old releases, and access to excluded namespaces.
