import assert from 'node:assert/strict'
import { test } from 'node:test'
import { authenticate, type Builder, checkBuilder, checkStatement, PREDICATE_TYPE } from '../src/provenance.ts'
import { uv } from './rules.ts'
import { fixture, refusalOf, verifier } from './support.ts'

const digest = `sha256:${'a'.repeat(64)}`
const builder: Builder = {
  issuer: 'https://token.actions.githubusercontent.com',
  repository: 'https://github.com/astral-sh/uv',
  identity: 'https://github.com/astral-sh/uv/.github/workflows/publish-docker-image.yml@refs/heads/main',
  ref: 'refs/heads/main',
  trigger: 'workflow_dispatch',
  runner: 'github-hosted',
}
const statement = {
  _type: 'https://in-toto.io/Statement/v1',
  predicateType: PREDICATE_TYPE,
  subject: [{ digest: { sha256: 'b'.repeat(64) } }, { digest: { sha256: 'a'.repeat(64) } }],
}
const refused = (check: () => void) => refusalOf((async () => check())())

test('almost the right builder is the wrong builder', async () => {
  const workflows = 'https://github.com/astral-sh/uv/.github/workflows'
  const impostors: [string, Builder][] = [
    ['issuer', { issuer: 'https://gitlab.com' }],
    ['repository', { repository: 'https://github.com/astral-sh/uv-2' }],
    ['repository', { repository: 'https://github.com/Astral-sh/uv' }],
    ['workflow', { identity: `${workflows}/publish-docker-image-yml@refs/heads/main` }],
    ['workflow', { identity: `${workflows}/publish-docker-image.yml.yml@refs/heads/main` }],
    ['workflow', { identity: `${workflows}/publish-docker-image.yml@refs/heads/main@refs/heads/main` }],
    ['workflow', { identity: `${workflows}/publish-docker-image.yml@refs/heads/other` }],
    ['workflow', { identity: builder.identity!.replace('astral-sh/uv', 'someone/shared-workflows') }],
    ['ref', { ref: 'refs/heads/Main', identity: `${workflows}/publish-docker-image.yml@refs/heads/Main` }],
    ['ref', { ref: 'refs/heads/main-2', identity: `${builder.identity}-2` }],
    ['ref', { ref: 'refs/tags/main', identity: `${workflows}/publish-docker-image.yml@refs/tags/main` }],
    ['trigger', { trigger: 'pull_request_target' }],
    ['runner', { runner: 'self-hosted' }],
  ]
  checkBuilder(uv, builder)
  for (const [check, change] of impostors)
    assert.equal(
      (await refused(() => checkBuilder(uv, { ...builder, ...change })))?.check,
      check,
      JSON.stringify(change),
    )
})

test('a certificate that leaves a claim out is refused', async () => {
  for (const claim of Object.keys(builder))
    assert.ok(await refused(() => checkBuilder(uv, { ...builder, [claim]: undefined })), claim)
})

test('a bare signature is not an attestation', async () => {
  const { verificationMaterial, mediaType } = fixture('uv-image').bundle
  const messageSignature = { messageDigest: { algorithm: 'SHA2_256', digest: 'AAAA' }, signature: 'AAAA' }
  const refusal = await refused(() => authenticate(verifier, { mediaType, verificationMaterial, messageSignature }))
  assert.match(refusal?.message ?? '', /holds a bare signature/)
})

test('only an in-toto provenance statement about the digest is accepted', async () => {
  const payloadType = 'application/vnd.in-toto+json'
  const sign = (payload: unknown, type = payloadType) => ({
    builder,
    payloadType: type,
    payload: Buffer.from(JSON.stringify(payload)),
  })
  checkStatement(digest, sign(statement))
  const wrong: [string, ReturnType<typeof sign>][] = [
    ['predicate', sign(statement, 'text/plain')],
    ['predicate', sign(null)],
    ['predicate', { builder, payloadType, payload: Buffer.from('not json') }],
    ['predicate', sign({ ...statement, _type: 'https://in-toto.io/Statement/v0.1' })],
    ['predicate', sign({ ...statement, predicateType: 'https://spdx.dev/Document/v2.3' })],
    ['subject', sign({ ...statement, subject: undefined })],
    ['subject', sign({ ...statement, subject: [null, { digest: { sha512: 'a'.repeat(128) } }] })],
  ]
  for (const [check, attestation] of wrong)
    assert.equal(
      (await refused(() => checkStatement(digest, attestation)))?.check,
      check,
      attestation.payload.toString(),
    )
})
