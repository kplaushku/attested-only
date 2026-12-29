# attested-only

A Kubernetes admission webhook that lets a container image run only if GitHub's build provenance proves it was built by
the repository, workflow and branch you named. When it refuses, it says which check failed and what was found.

Under construction: so far it can only take an image reference apart.

MIT licence.
