# 2. Take the build identity from the certificate

## Context

An attestation arrives in three layers. GitHub's API returns it, the statement inside describes the build, and the
certificate that signed it also describes the build. The statement and the certificate both name a repository, a
branch and a workflow, so the gate has to choose which one to believe.

## Decision

The API is not believed at all. Whatever it returns has to verify against Sigstore's keys, so a wrong answer can cause
a refusal but not an admission.

The statement is believed about two things only: its type and the digest it is about. A job that may sign attestations
can sign any statement it likes, including one that names somebody else's repository. The image name in the statement
is not compared either, so that a copy of the image in another registry can be admitted.

Who built the image is read from the certificate. Sigstore's certificate authority fills it in from a token that
GitHub issued for the job, and the job cannot change what GitHub writes there. The certificate's identity has to be
equal to `https://github.com/<repository>/<workflow>@<ref>`, built from the rule and from the ref in the same
certificate, and that ref has to be one the rule allows. `Verifier.verify` in `@sigstore/verify` can check the
identity too, but it uses a string as an unanchored regular expression, so `...@refs/heads/main` would also accept a
branch called `main-2`. The gate asks for the verified identity and compares it itself.

The trigger has a line of its own in the rule because the ref is not enough. A `pull_request_target` job runs on the
main branch and its certificate says `refs/heads/main`, while it may have built the code of a stranger's pull request.

## Consequences

The identity is the workflow file that contains the signing job. When a workflow calls another one, that is the called
file: uv is released by `release.yml`, but its images are signed by `publish-docker-image.yml`, and the rule must name
the second.

When the called workflow lives in another repository, its ref belongs to that repository, so the rule has to contain
it. The community projects of GitHub pin such a workflow to a commit. A rule for them either names the commit, and
changes each time the pin does, or ends in `@*` and accepts every version of the shared workflow.

## Alternatives considered

Reading the build from the statement, which is easier to parse.

Patterns for the workflow and the repository. They look convenient, and they are where checks like this one break.
GitHub published three advisories in 2026 about how `gh attestation verify` compared the same values: a dot that
[matched any character](https://github.com/cli/cli/security/advisories/GHSA-mm27-mwq9-fr5g), a workflow name that was
[only a prefix](https://github.com/cli/cli/security/advisories/GHSA-wjmr-j3rp-mh2g), and a branch name compared
[without regard to case](https://github.com/cli/cli/security/advisories/GHSA-4mq3-hpgx-9cx8). The one pattern left
here is an asterisk at the end of a ref or of an image name.
