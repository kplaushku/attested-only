import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Fetch } from '../src/github.ts'
import { authentik, uv } from './rules.ts'
import { createGate, fakeGitHub, fixture, refusalOf, uvBlob } from './support.ts'

const { digest, bundle } = fixture('uv-image')
const image = `${uv.image}@${digest}`

test('asks GitHub as documented and keeps the token away from the download host', async () => {
  const { fetch, requests } = fakeGitHub({ [digest]: [bundle] })
  await createGate([uv], { fetch, token: 'secret' }).decide(image)
  assert.deepEqual(
    requests.map(({ url }) => url),
    [
      `https://api.github.com/repos/astral-sh/uv/attestations/${digest}?predicate_type=https://slsa.dev/provenance/v1`,
      `https://bundles.example/${digest}/0`,
    ],
  )
  assert.equal(requests[0]?.headers.authorization, 'Bearer secret')
  assert.ok(!JSON.stringify(requests[1]).includes('secret'))
})

test('returns who built the image', async () => {
  const { fetch } = fakeGitHub({ [digest]: [bundle] })
  assert.deepEqual(await createGate([uv], { fetch }).decide(image), {
    identity: 'https://github.com/astral-sh/uv/.github/workflows/publish-docker-image.yml@refs/heads/main',
    issuer: 'https://token.actions.githubusercontent.com',
    repository: 'https://github.com/astral-sh/uv',
    commit: '5fa93ac02c84eea0a6dd6eb672562b94d79a75a6',
    ref: 'refs/heads/main',
    trigger: 'workflow_dispatch',
    runner: 'github-hosted',
    run: 'https://github.com/astral-sh/uv/actions/runs/50172925395/attempts/1',
  })
})

test('one good attestation among several is enough, whatever the others are', async () => {
  const { fetch } = fakeGitHub({
    [digest]: [null, fixture('authentik-main').bundle, fixture('uv-files').bundle, bundle],
  })
  assert.ok(await createGate([uv], { fetch }).decide(image))
})

test('when all fail, the refusal is about the one that came closest', async () => {
  const { fetch } = fakeGitHub({ [digest]: [fixture('uv-files').bundle, fixture('authentik-main').bundle, null] })
  assert.equal((await refusalOf(createGate([uv], { fetch }).decide(image)))?.check, 'workflow')
})

test('a rule with a prefix covers the images below it', async () => {
  const { fetch } = fakeGitHub({ [digest]: [bundle] })
  const gate = createGate([{ ...uv, image: 'ghcr.io/astral-sh/*' }, authentik], { fetch })
  assert.ok(await gate.decide(image))
  assert.equal((await refusalOf(gate.decide(`ghcr.io/astral-sh-2/uv@${digest}`)))?.check, 'rule')
})

test('the attested name does not matter, so a copy in another registry is admitted', async () => {
  const { fetch } = fakeGitHub({ [digest]: [bundle] })
  const gate = createGate([{ ...uv, image: 'registry.example/copies/uv' }], { fetch })
  assert.ok(await gate.decide(`registry.example/copies/uv@${digest}`))
})

test('an answer that makes no sense is a refusal, not a crash', async () => {
  const link = (url: unknown) => Response.json({ attestations: [{ bundle_url: url }] })
  const answers: [string, RegExp, (url: string) => Response][] = [
    ['an error page', /not valid JSON/, () => new Response('<html>')],
    ['another shape', /could not be asked/, () => Response.json({ attestations: 'none' })],
    ['a server error', /status 502/, () => new Response('', { status: 502 })],
    ['a bad token', /does not accept the token/, () => new Response('', { status: 401 })],
    ['too much data', /larger than the 4194304 bytes allowed/, () => new Response(new Uint8Array(5 * 1024 * 1024))],
    ['a link that is not https', /not https/, () => link('http://169.254.169.254/latest/meta-data')],
    ['no link', /could not be asked/, () => link(undefined)],
    [
      'a missing bundle',
      /status 404/,
      (url) => (url.includes('api.') ? link('https://bundles.example') : new Response('', { status: 404 })),
    ],
    [
      'half a bundle',
      /corrupt/,
      (url) =>
        url.includes('api.')
          ? link('https://bundles.example')
          : new Response(new Uint8Array(uvBlob.subarray(0, 5_000))),
    ],
  ]
  for (const [name, message, answer] of answers) {
    const fetch: Fetch = async (url) => answer(url)
    const refusal = await refusalOf(createGate([uv], { fetch }).decide(image))
    assert.equal(refusal?.check, 'lookup', name)
    assert.match(refusal.message, message, name)
  }
})

test('text that is not an image reference is quoted, not echoed', async () => {
  const refusal = await refusalOf(createGate([uv]).decide('nginx\n{"allowed":true}'))
  assert.equal(refusal?.check, 'reference')
  assert.ok(!refusal.message.includes('\n'))
})

test('a digest is looked up once, however many pods ask at the same time', async () => {
  const { fetch, requests } = fakeGitHub({ [digest]: [bundle] })
  const gate = createGate([uv], { fetch })
  await Promise.all(Array.from({ length: 100 }, () => gate.decide(image)))
  await gate.decide(`ghcr.io/astral-sh/uv:some-tag@${digest}`)
  assert.equal(requests.length, 2)
})

test('an admission is remembered for a day and a refusal for ten seconds', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const answers: Record<string, unknown[]> = {}
  const { fetch, requests } = fakeGitHub(answers)
  const gate = createGate([uv], { fetch })
  const lookups = async () => {
    const before = requests.length
    const refusal = await refusalOf(gate.decide(image))
    return [refusal?.check, requests.length - before]
  }
  assert.deepEqual(await lookups(), ['attestation', 1])
  answers[digest] = [bundle]
  t.mock.timers.tick(9_999)
  assert.deepEqual(await lookups(), ['attestation', 0])
  t.mock.timers.tick(1)
  assert.deepEqual(await lookups(), [undefined, 2])
  delete answers[digest]
  t.mock.timers.tick(24 * 60 * 60 * 1_000 - 1)
  assert.deepEqual(await lookups(), [undefined, 0])
  t.mock.timers.tick(1)
  assert.deepEqual(await lookups(), ['attestation', 1])
})
