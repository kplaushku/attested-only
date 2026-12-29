# 3. Cache verdicts

## Context

A digest always means the same bytes and a signature does not stop being valid, so a verdict could be kept forever.
But GitHub's way to withdraw a release is to delete its attestation, and a kept verdict would not notice. A refusal is
even less final: a pipeline often pushes an image some seconds before it attests it.

Asking again is not free. Without a token GitHub answers 60 requests an hour from one address, and a cluster usually
has one address. When GitHub is down, a verdict in memory is the only way a pod that moved to another node can start.

## Decision

Each replica keeps verdicts in memory: admissions for 24 hours, refusals for 10 seconds, failed lookups included. The
key is the rule together with the digest, because a digest that is right for one image proves nothing about another.
Requests that arrive while a digest is being verified wait for the same answer.

## Consequences

Deleting an attestation takes up to a day to have an effect.
`kubectl -n attested-only rollout restart deployment/attested-only` makes it immediate, and also forgets everything
else.

A replica that restarts during an outage of GitHub knows nothing and refuses everything outside the excluded
namespaces.

## Alternatives considered

Keeping admissions longer when GitHub cannot be reached. It would help in long outages, but then the answer to "is
this withdrawn release still admitted" depends on the state of the network, which is hard
to explain in an audit.

A store shared by the replicas. It would survive restarts, and it would be one more thing that must be up before a pod
can start, and one more thing that must be trusted.
