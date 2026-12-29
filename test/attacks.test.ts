import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { type TestContext, test } from 'node:test'
import type { Fetch } from '../src/github.ts'
import type { Rule } from '../src/policy.ts'
import type { Check } from '../src/refusal.ts'
import { authentik, coder, codeServer, evergreen, newt, uv } from './rules.ts'
import { createGate, type Fixture, fakeGitHub, fixture, refusalOf } from './support.ts'
import { startWebhook } from './webhook.ts'

type Outcome = { check: string; message: string }
type Attack = {
  threat: string
  check: Check | 'pod' | '400' | '408' | '413'
  how: string
  saying: RegExp
  attempt: (t: TestContext) => Promise<Outcome | undefined>
}

const unknown = `sha256:${'0'.repeat(64)}`

function present(rule: Rule, { digest, bundle }: Pick<Fixture, 'digest' | 'bundle'>) {
  const { fetch } = fakeGitHub({ [digest]: [bundle] })
  return refusalOf(createGate([rule], { fetch }).decide(`${rule.image}@${digest}`))
}

const attested = `${uv.image}@${fixture('uv-image').digest}`
const good = { name: 'app', image: attested }
const bad = { name: 'miner', image: `${uv.image}@${unknown}` }

function webhook(t: TestContext) {
  const { fetch } = fakeGitHub({ [fixture('uv-image').digest]: [fixture('uv-image').bundle] })
  const policy = { images: [uv, authentik], exemptNamespaces: ['kube-system'] }
  return startWebhook(t, createGate(policy.images, { fetch }), policy)
}

async function submit(t: TestContext, change: object): Promise<Outcome | undefined> {
  const { response } = await (await webhook(t)).submit(change)
  if (response.allowed) return undefined
  const message = response.status?.message ?? ''
  return { check: / fails the (\w+) check: /.exec(message)?.[1] ?? 'pod', message }
}

function tamper(change: (bundle: Fixture['bundle'], other: Fixture['bundle']) => void) {
  const { digest, bundle } = fixture('uv-image')
  change(bundle, fixture('uv-files').bundle)
  return present(uv, { digest, bundle })
}

const update = (t: TestContext, subResource: string, spec: object) =>
  submit(t, { operation: 'UPDATE', subResource, oldObject: { spec: { containers: [good] } }, object: { spec } })

const rejected = ({ status, body }: { status: number; body: { error: string } }) => ({
  check: String(status),
  message: body.error,
})

const ask = (fetch: Fetch) => refusalOf(createGate([uv], { fetch, patience: 20 }).decide(`${uv.image}@${unknown}`))

function postpone([entry]: Record<string, unknown>[], seconds: number) {
  if (entry) entry.integratedTime = String(Number(entry.integratedTime) + seconds)
}

const attacks: Attack[] = [
  {
    threat: 'An image nobody attested',
    check: 'attestation',
    how: 'GitHub answers 404 for the digest',
    saying: /no build provenance from astral-sh\/uv/,
    attempt: () => refusalOf(createGate([uv], fakeGitHub({})).decide(`${uv.image}@${unknown}`)),
  },
  {
    threat: 'An image referenced by tag',
    check: 'digest',
    how: '`ghcr.io/astral-sh/uv:latest`',
    saying: /pin the image as ghcr\.io\/astral-sh\/uv@sha256/,
    attempt: () => refusalOf(createGate([uv], fakeGitHub({})).decide(`${uv.image}:latest`)),
  },
  {
    threat: 'An image the policy does not mention',
    check: 'rule',
    how: '`nginx`, pinned by digest',
    saying: /no rule for docker\.io\/library\/nginx/,
    attempt: () => refusalOf(createGate([uv], fakeGitHub({})).decide(`nginx@${unknown}`)),
  },
  {
    threat: 'The attestation of another image',
    check: 'subject',
    how: "uv's real attestation, returned for a different digest",
    saying: /about sha256:63f07325/,
    attempt: () => present(uv, { digest: unknown, bundle: fixture('uv-image').bundle }),
  },
  {
    threat: 'A valid attestation from another repository',
    check: 'repository',
    how: "authentik's real attestation, for an image that must come from uv",
    saying:
      /says https:\/\/github\.com\/goauthentik\/authentik, the policy allows https:\/\/github\.com\/astral-sh\/uv$/,
    attempt: () => present(uv, fixture('authentik-main')),
  },
  {
    threat: 'The right repository, another workflow file',
    check: 'workflow',
    how: 'real: uv attests its release files from `release.yml`',
    saying: /release\.yml@refs\/heads\/main, the policy allows .*publish-docker-image\.yml@refs\/heads\/main$/,
    attempt: () => present(uv, fixture('uv-files')),
  },
  {
    threat: 'The right repository, a workflow of another one',
    check: 'workflow',
    how: 'real: evergreen is released by a workflow that several projects share',
    saying:
      /says https:\/\/github\.com\/github-community-projects\/ospo-reusable-workflows\/\.github\/workflows\/release\.yaml@3e055d5f/,
    attempt: () =>
      present({ ...evergreen, workflow: '.github/workflows/release.yaml' }, fixture('evergreen-shared-workflow')),
  },
  {
    threat: 'The right shared workflow at another version',
    check: 'workflow',
    how: 'the same image, under a rule that pins the shared workflow to its previous commit',
    saying: /@3e055d5f\w+, the policy allows .*@038160c3\w+$/,
    attempt: () => {
      const workflow = evergreen.workflow.replace(/@.*/, '@038160c3e14227cf7c1a7387217ac1623a969f0c')
      return present({ ...evergreen, workflow }, fixture('evergreen-shared-workflow'))
    },
  },
  {
    threat: 'The right workflow, another branch',
    check: 'ref',
    how: 'real: authentik builds `next` with the workflow that builds `main`',
    saying: /says refs\/heads\/next, the policy allows refs\/heads\/main$/,
    attempt: () => present(authentik, fixture('authentik-next')),
  },
  {
    threat: 'A pull request build',
    check: 'ref',
    how: 'real: an authentik pull request, same workflow again',
    saying: /says refs\/pull\/27722\/merge/,
    attempt: () => present(authentik, fixture('authentik-pull-request')),
  },
  {
    threat: 'A pull request event that reports the main branch',
    check: 'trigger',
    how: 'real: code-server attests files from `pull_request_target`',
    saying: /says pull_request_target, the policy allows push or release or workflow_dispatch$/,
    attempt: () => present(codeServer, fixture('code-server-files')),
  },
  {
    threat: 'A self-hosted runner',
    check: 'runner',
    how: 'real: newt 1.23.0',
    saying: /says self-hosted, the policy allows github-hosted$/,
    attempt: () => present(newt, fixture('newt-self-hosted')),
  },
  {
    threat: 'A signed statement that is not provenance',
    check: 'predicate',
    how: 'real: a release note coder signs for the same image, with the same workflow',
    saying: /is https:\/\/coder\.com\/attestations\/release\/v1, not https:\/\/slsa\.dev\/provenance\/v1$/,
    attempt: () => present(coder, fixture('coder-release-notes')),
  },
  {
    threat: 'A changed statement',
    check: 'signature',
    how: 'the digest inside the signed payload is replaced',
    saying: /payload hash mismatch/,
    attempt: () =>
      tamper(({ dsseEnvelope }) => {
        const statement = JSON.parse(Buffer.from(dsseEnvelope.payload, 'base64').toString())
        statement.subject[0].digest.sha256 = 'f'.repeat(64)
        dsseEnvelope.payload = Buffer.from(JSON.stringify(statement)).toString('base64')
      }),
  },
  {
    threat: 'The right claims from another certificate authority',
    check: 'signature',
    how: "uv's certificate is copied field by field and issued by a made-up authority",
    saying: /no valid certificate path/,
    attempt: () => present(uv, fixture('uv-image-forged')),
  },
  {
    threat: 'A log entry borrowed from another attestation',
    check: 'signature',
    how: 'the entry is replaced with a valid one from the same repository',
    saying: /tlog entry signature mismatch/,
    attempt: () =>
      tamper((bundle, other) => {
        bundle.verificationMaterial.tlogEntries = other.verificationMaterial.tlogEntries
      }),
  },
  {
    threat: 'No transparency log entry',
    check: 'signature',
    how: 'the entry is removed',
    saying: /expected 1 timestamps, got 0/,
    attempt: () =>
      tamper(({ verificationMaterial }) => {
        verificationMaterial.tlogEntries = []
      }),
  },
  {
    threat: 'A log entry that does not prove its time',
    check: 'signature',
    how: "the log's signature over the time is removed, and the certificate has long expired",
    saying: /expected 1 timestamps, got 0/,
    attempt: () =>
      tamper(({ verificationMaterial }) => void delete verificationMaterial.tlogEntries[0]?.inclusionPromise),
  },
  {
    threat: 'A forged signing time',
    check: 'signature',
    how: 'the time in the log entry is moved by one minute, still inside the validity of the certificate',
    saying: /inclusion promise could not be verified/,
    attempt: () => tamper(({ verificationMaterial }) => postpone(verificationMaterial.tlogEntries, 60)),
  },
  {
    threat: 'A signature made after the certificate expired',
    check: 'signature',
    how: 'the time in the log entry is moved by one hour; these certificates live ten minutes',
    saying: /not valid or expired at the specified date/,
    attempt: () => tamper(({ verificationMaterial }) => postpone(verificationMaterial.tlogEntries, 3_600)),
  },
  {
    threat: 'GitHub cannot be reached',
    check: 'lookup',
    how: 'the connection fails',
    saying: /fetch failed, getaddrinfo ENOTFOUND/,
    attempt: () =>
      ask(() =>
        Promise.reject(new TypeError('fetch failed', { cause: new Error('getaddrinfo ENOTFOUND api.github.com') })),
      ),
  },
  {
    threat: 'The GitHub rate limit is used up',
    check: 'lookup',
    how: 'GitHub answers 403 with no requests remaining',
    saying: /used up until 2026-12-29T08:00:00\.000Z, set GITHUB_TOKEN/,
    attempt: () => {
      const headers = { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1798531200' }
      return ask(async () => new Response('', { status: 403, headers }))
    },
  },
  {
    threat: 'GitHub does not answer',
    check: 'lookup',
    how: 'the connection stays open until the deadline',
    saying: /timeout/,
    attempt: () => {
      // keeps the event loop alive on Node 22
      const connection = setTimeout(() => {}, 5_000)
      const silence = (signal: AbortSignal | null | undefined) =>
        new Promise<Response>((_, reject) => signal?.addEventListener('abort', () => reject(signal.reason)))
      return ask((_, { signal }) => silence(signal).finally(() => clearTimeout(connection)))
    },
  },
  {
    threat: 'An init container nobody attested',
    check: 'attestation',
    how: 'next to a container that is fine',
    saying: new RegExp(`^${bad.image} fails`),
    attempt: (t) => submit(t, { object: { spec: { containers: [good], initContainers: [bad] } } }),
  },
  {
    threat: 'A sidecar nobody attested',
    check: 'attestation',
    how: 'next to a container that is fine',
    saying: new RegExp(`^${bad.image} fails`),
    attempt: (t) => submit(t, { object: { spec: { containers: [good, bad] } } }),
  },
  {
    threat: 'An image mounted as a volume',
    check: 'attestation',
    how: 'a volume of type `image` next to a container that is fine',
    saying: new RegExp(`^${bad.image} fails`),
    attempt: (t) =>
      submit(t, {
        object: { spec: { containers: [good], volumes: [{ name: 'tools', image: { reference: bad.image } }] } },
      }),
  },
  {
    threat: 'An ephemeral container in a running pod',
    check: 'attestation',
    how: 'the update `kubectl debug` sends to `pods/ephemeralcontainers`',
    saying: new RegExp(`^${bad.image} fails`),
    attempt: (t) => update(t, 'ephemeralcontainers', { containers: [good], ephemeralContainers: [bad] }),
  },
  {
    threat: 'A container added to a running pod',
    check: 'attestation',
    how: 'an update of `pods/dynamic`, new in Kubernetes 1.38',
    saying: new RegExp(`^${bad.image} fails`),
    attempt: (t) => update(t, 'dynamic', { containers: [good, bad] }),
  },
  {
    threat: 'Another image for a running container',
    check: 'attestation',
    how: 'the update `kubectl set image` sends for a pod',
    saying: new RegExp(`^${bad.image} fails`),
    attempt: (t) => update(t, '', { containers: [{ ...bad, name: good.name }] }),
  },
  {
    threat: 'A pod that says it is in an exempt namespace',
    check: 'attestation',
    how: 'its metadata says `kube-system`, the request says `default`',
    saying: new RegExp(`^${bad.image} fails`),
    attempt: (t) => submit(t, { object: { metadata: { namespace: 'kube-system' }, spec: { containers: [bad] } } }),
  },
  {
    threat: 'An admitted digest under the name of another image',
    check: 'repository',
    how: "uv's digest as authentik's image, in the same pod as uv",
    saying:
      /says https:\/\/github\.com\/astral-sh\/uv, the policy allows https:\/\/github\.com\/goauthentik\/authentik$/,
    attempt: (t) => {
      const renamed = attested.replace(uv.image, authentik.image)
      return submit(t, {
        object: { spec: { initContainers: [good], containers: [{ name: 'server', image: renamed }] } },
      })
    },
  },
  {
    threat: 'A pod that names thousands of images',
    check: 'pod',
    how: '15,000 different digests, enough to use up the memory of the gate and the GitHub limit',
    saying: /names 15000 different images, this webhook accepts up to 50$/,
    attempt: (t) => {
      const image = (i: number) => `${uv.image}@sha256:${String(i).padStart(64, '0')}`
      const containers = Array.from({ length: 15_000 }, (_, i) => ({ name: `c${i}`, image: image(i) }))
      return submit(t, { object: { spec: { containers } } })
    },
  },
  {
    threat: 'A review of something that is not a pod',
    check: 'pod',
    how: 'a Deployment, because the webhook was registered for the wrong resource',
    saying: /it is not a pod/,
    attempt: (t) => {
      const resource = { group: 'apps', version: 'v1', resource: 'deployments' }
      return submit(t, {
        resource,
        object: { spec: { containers: [good], template: { spec: { containers: [bad] } } } },
      })
    },
  },
  {
    threat: 'A review that is cut short',
    check: '400',
    how: 'half of a JSON document',
    saying: /not JSON/,
    attempt: async (t) =>
      rejected(await (await webhook(t)).send('POST', '/validate', '{"kind":"AdmissionReview","requ')),
  },
  {
    threat: 'A small review that needs a lot of memory',
    check: '413',
    how: '6 MB of nested brackets, which would take 500 MB once parsed',
    saying: /more than the 400000 arrays and objects allowed/,
    attempt: async (t) => {
      const depth = 3 * 1024 * 1024
      return rejected(await (await webhook(t)).send('POST', '/validate', '['.repeat(depth) + ']'.repeat(depth)))
    },
  },
  {
    threat: 'A review that is too large',
    check: '413',
    how: '8 MB of JSON',
    saying: /larger than the 7340032 bytes allowed/,
    attempt: async (t) =>
      rejected(await (await webhook(t)).send('POST', '/validate', JSON.stringify('x'.repeat(8 * 1024 * 1024)))),
  },
]

for (const { threat, check, saying, attempt } of attacks)
  test(`refuses: ${threat}`, { timeout: 5_000 }, async (t) => {
    const refusal = await attempt(t)
    assert.equal(refusal?.check, check, refusal?.message)
    assert.match(refusal.message, saying)
  })

test('admits each real attestation under a rule that describes it, so nothing else caused the refusals above', async () => {
  const honest: [string, Rule][] = [
    ['uv-image', uv],
    ['uv-files', { ...uv, workflow: '.github/workflows/release.yml' }],
    ['authentik-main', authentik],
    ['authentik-next', { ...authentik, refs: ['refs/heads/next'] }],
    ['authentik-pull-request', { ...authentik, refs: ['refs/pull/*'], triggers: ['pull_request'] }],
    ['code-server-files', { ...codeServer, triggers: ['pull_request_target'] }],
    ['newt-self-hosted', { ...newt, runners: ['self-hosted'] }],
    ['evergreen-shared-workflow', evergreen],
    ['evergreen-shared-workflow', { ...evergreen, workflow: evergreen.workflow.replace(/@.*/, '@*') }],
  ]
  for (const [name, rule] of honest) {
    assert.equal(await present(rule, fixture(name)), undefined, name)
  }
})

test('the threat model lists exactly these attacks', () => {
  const document = readFileSync(new URL('../docs/threat-model.md', import.meta.url), 'utf8')
  const rows = document.split('\n').filter((line) => /^\| .+ \| `.+` \| .+ \|$/.test(line))
  assert.deepEqual(
    rows,
    attacks.map(({ threat, check, how }) => `| ${threat} | \`${check}\` | ${how} |`),
  )
})
