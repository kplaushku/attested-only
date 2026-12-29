# Fixtures

Real attestations, downloaded from GitHub on 2026-12-29 and not edited. Each file records the image or file it is about,
the repository and the digest, so it can be downloaded again with

    gh attestation download oci://<image>@<digest> --repo <repository>

They are public records: the same statements are in Sigstore's transparency log. The projects were chosen because
their builds show the property a test needs, and none of them did anything wrong.

| File | What it is |
|---|---|
| `uv-image` | uv's container image, signed by a workflow that the release workflow calls |
| `uv-files` | the files of the same uv release, signed by the release workflow itself |
| `authentik-main`, `authentik-next`, `authentik-pull-request` | three images from one workflow: two branches and a pull request |
| `code-server-files` | release files built by a `pull_request_target` event, which runs on the main branch |
| `newt-self-hosted` | an image built on a self-hosted runner |
| `evergreen-shared-workflow` | an image signed by a workflow that lives in another repository |
| `coder-release-notes` | an attestation that is not provenance, for an image that also has provenance |
| `uv-image.json.sn` | `uv-image` as GitHub stores it, compressed with snappy |
| `trusted-root.json` | the public Sigstore keys and certificates, from its TUF repository on the same day |

`uv-image-forged` is the one that is not real. Its certificate copies every field and extension of uv's certificate,
including the name and key identifier of the issuer, but it was issued by an authority made up for the test, and the
statement is signed again with the matching key.
