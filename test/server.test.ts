import assert from 'node:assert/strict'
import { once } from 'node:events'
import { writeFileSync } from 'node:fs'
import { connect } from 'node:tls'
import { test } from 'node:test'
import { uv } from './rules.ts'
import { createGate, fakeGitHub, fixture } from './support.ts'
import { createCertificate, startWebhook } from './webhook.ts'

const { digest, bundle } = fixture('uv-image')
const image = `${uv.image}@${digest}`
const app = { name: 'app', image }
const policy = { images: [uv], exemptNamespaces: ['kube-system'] }
const down = async () => assert.fail('GitHub is not to be asked')

test('admits an attested pod and writes one line to the audit log', async (t) => {
  const webhook = await startWebhook(t, createGate([uv], fakeGitHub({ [digest]: [bundle] })), policy)
  const pod = {
    metadata: { generateName: 'demo-' },
    spec: { containers: [app], initContainers: [{ ...app, name: 'setup' }] },
  }
  const { status, response } = await webhook.submit({ object: pod, userInfo: { username: 'jane' } })
  assert.equal(status, 200)
  assert.deepEqual(response, { uid: 'a-uid', allowed: true })
  const [{ time, ms, ...line } = {}, ...more] = webhook.logs
  assert.ok(Date.parse(time) > 0 && ms >= 0 && more.length === 0)
  assert.deepEqual(line, {
    uid: 'a-uid',
    namespace: 'default',
    pod: 'demo-',
    operation: 'CREATE',
    user: 'jane',
    allowed: true,
    images: [
      {
        image,
        admitted: true,
        commit: '5fa93ac02c84eea0a6dd6eb672562b94d79a75a6',
        run: 'https://github.com/astral-sh/uv/actions/runs/50172925395/attempts/1',
      },
    ],
  })
})

test('names every refused image, one per line', async (t) => {
  const webhook = await startWebhook(t, createGate([uv], fakeGitHub({ [digest]: [bundle] })), policy)
  const containers = [app, { name: 'web', image: 'nginx:1.29' }, { name: 'old', image: `${uv.image}:0.9` }]
  const { response } = await webhook.submit({ object: { spec: { containers } } })
  assert.equal(response.status?.code, 403)
  assert.equal(
    response.status.message,
    'nginx:1.29 fails the rule check: the policy has no rule for docker.io/library/nginx\n' +
      'ghcr.io/astral-sh/uv:0.9 fails the digest check: a tag can move after it was checked, pin the image as ghcr.io/astral-sh/uv@sha256:...',
  )
  assert.deepEqual(
    webhook.logs[0]?.images.map(({ check }: { check?: string }) => check),
    [undefined, 'rule', 'digest'],
  )
})

test('a running pod can be updated while GitHub is down, but only with what it already runs', async (t) => {
  const webhook = await startWebhook(t, createGate([uv], { fetch: down }), policy)
  const running = { spec: { containers: [{ name: 'old', image: 'nginx:1.29' }] } }
  const update = (spec: object) =>
    webhook.submit({ operation: 'UPDATE', oldObject: running, object: { metadata: { labels: { a: 'b' } }, spec } })
  assert.equal((await update(running.spec)).response.allowed, true)
  const { response } = await update({ containers: [...running.spec.containers, { name: 'new', image: 'nginx:1.29' }] })
  assert.match(response.status?.message ?? '', /^nginx:1\.29 fails the rule check/)
})

test('exempt namespaces are admitted without a question, and the log says so', async (t) => {
  const webhook = await startWebhook(t, createGate([uv], { fetch: down }), policy)
  const { response } = await webhook.submit({
    namespace: 'kube-system',
    object: { spec: { containers: [{ name: 'dns', image: 'coredns' }] } },
  })
  assert.equal(response.allowed, true)
  assert.equal(webhook.logs[0]?.note, 'namespace kube-system is exempt')
})

test('a review without a readable pod is refused', async (t) => {
  const webhook = await startWebhook(t, createGate([uv], { fetch: down }), policy)
  const objects = [
    undefined,
    null,
    {},
    { spec: {} },
    { spec: { containers: [null] } },
    { spec: { containers: [{ name: 'app' }] } },
  ]
  for (const object of [...objects, { spec: { containers: [app], volumes: [{ name: 'data', image: {} }] } }]) {
    const { status, response } = await webhook.submit({ object })
    assert.equal(status, 200)
    assert.equal(response.allowed, false, JSON.stringify(object))
    assert.match(response.status?.message ?? '', /cannot read this object/)
  }
})

test('anything that is not a review gets an error, which the API server counts as a refusal', async (t) => {
  const webhook = await startWebhook(t, createGate([uv], { fetch: down }), policy)
  const bodies = [
    'null',
    '[]',
    '{}',
    '{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}',
    '{"apiVersion":"admission.k8s.io/v1beta1","kind":"AdmissionReview","request":{"uid":"1"}}',
  ]
  for (const body of bodies) assert.equal((await webhook.send('POST', '/validate', body)).status, 400, body)
  for (const path of ['/', '//', '/validate/x', '/%'])
    assert.equal((await webhook.send('POST', path, '{}')).status, 404, path)
  assert.equal((await webhook.send('GET', '/validate')).status, 404)
  assert.equal((await webhook.send('GET', '/healthz')).status, 200)
})

test('a bug in the gate is an error, not an admission', async (t) => {
  const gate = createGate([uv])
  gate.decide = () => Promise.reject(new TypeError('a bug'))
  const webhook = await startWebhook(t, gate, policy)
  assert.equal((await webhook.submit({ object: { spec: { containers: [app] } } })).status, 500)
  assert.equal(webhook.logs[0]?.error, 'a bug')
})

test('a client that never finishes its request is disconnected', { timeout: 5_000 }, async (t) => {
  const { server, port, ca } = await startWebhook(t, createGate([uv]), policy)
  server.headersTimeout = server.requestTimeout = 100
  const socket = connect({ port, host: 'localhost', ca })
  socket.write('POST /validate HTTP/1.1\r\nhost: gate\r\ncontent-length: 1000\r\n\r\n{')
  const [answer] = await once(socket, 'data')
  assert.match(answer.toString(), /^HTTP\/1\.1 408 /)
})

test('a review that is too large does not harm the next one on the same connection', async (t) => {
  const webhook = await startWebhook(t, createGate([uv], fakeGitHub({ [digest]: [bundle] })), policy)
  const tooLarge = JSON.stringify('x'.repeat(8 * 1024 * 1024))
  for (let i = 0; i < 10; i++) {
    assert.equal((await webhook.send('POST', '/validate', tooLarge)).status, 413)
    assert.equal((await webhook.submit({ object: { spec: { containers: [app] } } })).response.allowed, true)
  }
})

test('a renewed certificate is used without a restart, and a broken one is not', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval'] })
  const { port, directory, logs } = await startWebhook(t, createGate([uv]), policy)
  const presented = async () => {
    const socket = connect({ port, host: 'localhost', rejectUnauthorized: false })
    await once(socket, 'secureConnect')
    const { fingerprint256 } = socket.getPeerCertificate()
    socket.destroy()
    return fingerprint256
  }
  const first = await presented()
  createCertificate(directory)
  assert.equal(await presented(), first)
  t.mock.timers.tick(60_000)
  const second = await presented()
  assert.notEqual(second, first)
  writeFileSync(`${directory}/tls.crt`, 'not a certificate')
  t.mock.timers.tick(60_000)
  assert.equal(await presented(), second)
  assert.match(logs.at(-1)?.error, /the certificate in .* cannot be used/)
})

test('idle connections outlive those of the API server', async (t) => {
  const { server } = await startWebhook(t, createGate([uv]), policy)
  assert.ok(server.keepAliveTimeout > 90_000)
})
