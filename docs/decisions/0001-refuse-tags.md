# 1. Refuse tags

## Context

A tag is resolved at least twice: once by whoever checks the image, and again by the kubelet of every node that starts
the pod, which can be weeks later when a node is replaced. Between two of those moments the tag can move. A gate that
resolves `api:v2`, verifies what it finds and admits the pod has verified one image and allowed another.

## Decision

An image without a `sha256` digest is refused, and the message shows the form to use. `name:tag@sha256:...` is
accepted. Kubernetes pulls by the digest when there is one, and the tag tells people which version it is.

## Consequences

Every manifest that reaches the cluster needs digests. [Renovate](https://docs.renovatebot.com/docker/) can add them
and keep them current, but a Helm chart from somebody else usually has tags, and its values have to be overridden
before it can be installed.

## Alternatives considered

Rewriting the pod with a mutating webhook, so that it runs the digest that was verified. policy-controller and Kyverno
can do this, and it is kinder to users. It also means that what runs is not what is in Git, that the gate needs
credentials for every registry, and that the same manifest gives different pods on different days.
A refusal shows up on the first try.
