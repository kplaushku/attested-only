import { readFileSync } from 'node:fs'
import type { IncomingMessage } from 'node:http'
import { createServer, type Server } from 'node:https'
import { join } from 'node:path'
import { type AdmissionRequest, explain, review } from './admission.ts'
import type { Gate } from './gate.ts'
import type { Policy } from './policy.ts'
import { readAtMost, TooLarge } from './read.ts'

const MAX_REVIEW = 7 * 1024 * 1024

/** nested JSON needs far more memory than its size */
const MAX_NODES = 400_000

const TIMEOUTS = {
  handshakeTimeout: 5_000,
  headersTimeout: 5_000,
  requestTimeout: 10_000,
  connectionsCheckingInterval: 1_000,
  // longer than the 90s keep-alive of the API server
  keepAliveTimeout: 120_000,
}

class Malformed extends Error {}

type WebhookOptions = {
  gate: Gate
  policy: Policy
  tls: string
  log: (record: object) => void
}

export function createWebhook({ gate, policy, tls, log }: WebhookOptions): Server {
  const certificate = () => ({ cert: readFileSync(join(tls, 'tls.crt')), key: readFileSync(join(tls, 'tls.key')) })
  const server = createServer({ ...certificate(), ...TIMEOUTS }, async (request, reply) => {
    const send = (status: number, body: object) => {
      reply.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    }
    const path = request.url?.split('?')[0]
    if (request.method === 'GET' && path === '/healthz') return send(200, { ok: true })
    if (request.method !== 'POST' || path !== '/validate')
      return send(404, { error: 'POST an AdmissionReview to /validate' })

    const time = new Date()
    try {
      const admission = await readReview(request)
      const verdict = await review(gate, policy, admission)
      const { uid, namespace, operation, subResource, userInfo, object } = admission
      const pod = object?.metadata?.name ?? object?.metadata?.generateName
      const ms = Date.now() - time.getTime()
      log({ time, uid, namespace, pod, operation, subResource, user: userInfo?.username, ...verdict, ms })
      const status = { code: 403, reason: 'Forbidden', message: explain(verdict) }
      const response = verdict.allowed ? { uid, allowed: true } : { uid, allowed: false, status }
      send(200, { apiVersion: 'admission.k8s.io/v1', kind: 'AdmissionReview', response })
    } catch (error) {
      const { message } = error as Error
      log({ time, error: message })
      // drain the body, or the connection is reset
      request.resume()
      send(error instanceof TooLarge ? 413 : error instanceof Malformed ? 400 : 500, { error: message })
    }
  })

  const renew = () => {
    try {
      server.setSecureContext(certificate())
    } catch (error) {
      log({ time: new Date(), error: `the certificate in ${tls} cannot be used: ${(error as Error).message}` })
    }
  }
  setInterval(renew, 60_000).unref()
  return server
}

async function readReview(request: IncomingMessage): Promise<AdmissionRequest> {
  const bytes = await readAtMost(MAX_REVIEW, request.iterator({ destroyOnReturn: false }))
  let nodes = 0
  for (let i = 0; i < bytes.length; i++) if (bytes[i] === 0x5b || bytes[i] === 0x7b) nodes++
  if (nodes > MAX_NODES) throw new TooLarge(`more than the ${MAX_NODES} arrays and objects allowed`)

  let body: { apiVersion?: unknown; kind?: unknown; request?: AdmissionRequest } | null
  try {
    body = JSON.parse(bytes.toString())
  } catch {
    throw new Malformed('the body is not JSON')
  }
  if (
    body?.apiVersion !== 'admission.k8s.io/v1' ||
    body.kind !== 'AdmissionReview' ||
    typeof body.request?.uid !== 'string'
  )
    throw new Malformed('the body is not an AdmissionReview of admission.k8s.io/v1 with a request')
  return body.request
}
