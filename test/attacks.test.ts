import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { Rule } from '../src/policy.ts'
import type { Check } from '../src/refusal.ts'
import { authentik, coder, codeServer, newt, uv } from './rules.ts'
import { createGate, type Fixture, fakeGitHub, fixture, refusalOf } from './support.ts'

type Attack = { threat: string; check: Check; how: string; saying: RegExp; attempt: () => Promise<unknown> }

const unknown = `sha256:${'0'.repeat(64)}`

function present(rule: Rule, { digest, bundle }: Pick<Fixture, 'digest' | 'bundle'>) {
  const { fetch } = fakeGitHub({ [digest]: [bundle] })
  return createGate([rule], { fetch }).decide(`${rule.image}@${digest}`)
}

function tamper(change: (bundle: Fixture['bundle'], other: Fixture['bundle']) => void) {
  const { digest, bundle } = fixture('uv-image')
  change(bundle, fixture('uv-files').bundle)
  return present(uv, { digest, bundle })
}

function postpone([entry]: Record<string, unknown>[], seconds: number) {
  if (entry) entry.integratedTime = String(Number(entry.integratedTime) + seconds)
}

const attacks: Attack[] = [
  {
    threat: 'An image nobody attested',
    check: 'attestation',
    how: 'GitHub answers 404 for the digest',
    saying: /no build provenance from astral-sh\/uv/,
    attempt: () => createGate([uv], fakeGitHub({})).decide(`${uv.image}@${unknown}`),
  },
  {
    threat: 'An image referenced by tag',
    check: 'digest',
    how: '`ghcr.io/astral-sh/uv:latest`',
    saying: /pin the image as ghcr\.io\/astral-sh\/uv@sha256/,
    attempt: () => createGate([uv], fakeGitHub({})).decide(`${uv.image}:latest`),
  },
  {
    threat: 'An image the policy does not mention',
    check: 'rule',
    how: '`nginx`, pinned by digest',
    saying: /no rule for docker\.io\/library\/nginx/,
    attempt: () => createGate([uv], fakeGitHub({})).decide(`nginx@${unknown}`),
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
    saying: /says https:\/\/github\.com\/goauthentik\/authentik, the policy allows https:\/\/github\.com\/astral-sh\/uv$/,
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
    attempt: () => tamper(({ verificationMaterial }) => void (verificationMaterial.tlogEntries = [])),
  },
  {
    threat: 'A log entry that does not prove its time',
    check: 'signature',
    how: "the log's signature over the time is removed, and the certificate has long expired",
    saying: /expected 1 timestamps, got 0/,
    attempt: () => tamper(({ verificationMaterial }) => void delete verificationMaterial.tlogEntries[0]?.inclusionPromise),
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
      createGate([uv], {
        fetch: () => Promise.reject(new TypeError('fetch failed', { cause: new Error('getaddrinfo ENOTFOUND api.github.com') })),
      }).decide(`${uv.image}@${unknown}`),
  },
  {
    threat: 'The GitHub rate limit is used up',
    check: 'lookup',
    how: 'GitHub answers 403 with no requests remaining',
    saying: /used up until 2026-12-29T08:00:00\.000Z, set GITHUB_TOKEN/,
    attempt: () =>
      createGate([uv], {
        fetch: async () =>
          new Response('', { status: 403, headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1798531200' } }),
      }).decide(`${uv.image}@${unknown}`),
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
      return createGate([uv], {
        patience: 20,
        fetch: (_, { signal }) => silence(signal).finally(() => clearTimeout(connection)),
      }).decide(`${uv.image}@${unknown}`)
    },
  },
]

for (const { threat, check, saying, attempt } of attacks)
  test(`refuses: ${threat}`, { timeout: 5_000 }, async () => {
    const refusal = await refusalOf(attempt())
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
  ]
  for (const [name, rule] of honest) {
    const { digest, bundle } = fixture(name)
    const builder = await present(rule, { digest, bundle })
    assert.equal(builder.repository, `https://github.com/${rule.repository}`, name)
  }
})

test('the threat model lists exactly these attacks', () => {
  const document = readFileSync(new URL('../docs/threat-model.md', import.meta.url), 'utf8')
  const rows = document.split('\n').filter((line) => /^\| .+ \| `.+` \| .+ \|$/.test(line))
  assert.deepEqual(rows, attacks.map(({ threat, check, how }) => `| ${threat} | \`${check}\` | ${how} |`))
})
