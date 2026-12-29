import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { Agent, request } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { Gate } from '../src/gate.ts'
import type { Policy } from '../src/policy.ts'
import { createWebhook } from '../src/server.ts'

export function createCertificate(directory = mkdtempSync(join(tmpdir(), 'attested-only-'))): string {
  const files = ['-keyout', join(directory, 'tls.key'), '-out', join(directory, 'tls.crt')]
  const subject = ['-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost']
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', ...subject, ...files], { stdio: 'ignore' })
  return directory
}

export async function startWebhook(t: Pick<TestContext, 'after'>, gate: Gate, policy: Policy) {
  const directory = createCertificate()
  const ca = readFileSync(join(directory, 'tls.crt'))
  const logs: Record<string, any>[] = []
  const server = createWebhook({
    gate,
    policy,
    tls: directory,
    log: (record) => logs.push(JSON.parse(JSON.stringify(record))),
  })
  server.listen(0)
  await once(server, 'listening')
  const agent = new Agent({ keepAlive: true, ca })
  t.after(() => {
    agent.destroy()
    server.close().closeAllConnections()
    rmSync(directory, { recursive: true })
  })
  const { port } = server.address() as AddressInfo

  const send = (method: string, path: string, body?: string) =>
    new Promise<{ status: number; body: any }>((resolve, reject) => {
      const call = request({ host: 'localhost', port, method, path, agent }, async (response) => {
        let text = ''
        for await (const chunk of response) text += chunk
        resolve({ status: response.statusCode ?? 0, body: JSON.parse(text) })
      })
      call.on('error', reject).end(body)
    })

  const submit = async (change: object) => {
    const resource = { group: '', version: 'v1', resource: 'pods' }
    const review = { uid: 'a-uid', operation: 'CREATE', namespace: 'default', resource, ...change }
    const { status, body } = await send(
      'POST',
      '/validate?timeout=10s',
      JSON.stringify({ apiVersion: 'admission.k8s.io/v1', kind: 'AdmissionReview', request: review }),
    )
    return {
      status,
      response: body.response as { uid: string; allowed: boolean; status?: { code: number; message: string } },
    }
  }
  return { server, port, directory, ca, logs, send, submit }
}
