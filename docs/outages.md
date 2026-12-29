# Outages

Pods that are running keep running. New pods are refused everywhere except in `kube-system` and `attested-only`, and
so are updates of pods, such as a new label. This includes pods that a Deployment or a node failure wants to replace.
The message is not one of the gate's: it says `failed calling webhook "attested-only.kplaushku.github.io"`.

First see why:

    kubectl -n attested-only get pods
    kubectl -n attested-only logs -l app=attested-only

If the cluster cannot wait, take the webhook away. This always works, because the API server never sends changes of
webhook configurations to webhooks:

    kubectl delete validatingwebhookconfiguration attested-only

From that moment nothing is checked. Run `deploy/install.sh` again when the gate is healthy. Pods that were created in
between are not looked at afterwards. This lists the images in the cluster that the policy refuses:

    kubectl get pods -A -o jsonpath="{.items[*].spec['initContainers', 'containers'][*].image}" | tr ' ' '\n' | sort -u |
      xargs node src/cli.ts check --policy policy.yaml | grep -A1 ^refused

## Outage of GitHub or Sigstore

The gate answers, and refuses what it does not remember. The message says `GitHub could not be asked`. Images that a
replica verified in the last 24 hours are still admitted by that replica.

Sigstore is needed at start, for its current keys, and once a day after that. If the daily refresh fails the old keys
stay in use and the log says so. If the first one fails the gate does not start.

## Preparation

Give the gate a GitHub token in a cluster with more than a few images. It needs no permissions for public
repositories:

    kubectl -n attested-only create secret generic github --from-literal=token=<token>

The certificate that `deploy/install.sh` creates is valid for ten years. The gate reads the secret `tls` again every
minute, so a new certificate can be written there at any time. Put the old and the new authority in the `caBundle` of
the webhook configuration while the change is under way, or the API server will not trust one of the two.
