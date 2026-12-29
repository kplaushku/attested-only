# 4. Cover all namespaces by default

## Context

The webhook runs in the cluster it guards and fails closed. If it covered its own namespace, or the network plugin its
pods need, one bad night would leave a cluster where the gate cannot start because the gate is not running.

## Decision

The webhook covers every namespace except `kube-system` and `attested-only`, matched by `kubernetes.io/metadata.name`.
The API server sets that label and nobody can change it. `failurePolicy` is `Fail`.

The policy file has a list of its own, `exemptNamespaces`, for namespaces that should be free of the check for other
reasons. Those still go through the gate, so each pod leaves a line in the audit log.

## Consequences

Whoever installs the gate has to add the namespaces of their network and storage plugins to the selector, and nothing
warns them if they forget. Anyone who can create pods in an excluded namespace is past the gate. While the gate is
down, no other pod starts anywhere: [what to do then](../outages.md).

## Alternatives considered

Covering only the namespaces that carry a label, which is what GitHub's guide for policy-controller does. It is the
safer way to introduce a gate in a cluster that is already busy, and changing the operator of the selector to `In`
with one namespace gives the same effect for a trial. As the final state it leaves every new namespace open until
somebody remembers the label.

`failurePolicy: Ignore`. Making the gate slow or taking it down would then be a way in.
