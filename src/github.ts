import { PREDICATE_TYPE } from './provenance.ts'
import { reason, Refusal } from './refusal.ts'
import { decompress } from './snappy.ts'

const MAX_BYTES = 4 * 1024 * 1024

export type Fetch = (url: string, init: RequestInit) => Promise<Response>
export type Connection = { fetch: Fetch; token: string | undefined; signal: AbortSignal }

export const listAttestations = (repository: string, digest: string, { fetch, token, signal }: Connection) =>
  asking(async (): Promise<string[]> => {
    const url = `https://api.github.com/repos/${repository}/attestations/${digest}?predicate_type=${PREDICATE_TYPE}`
    const headers = {
      accept: 'application/vnd.github+json',
      'user-agent': 'attested-only',
      'x-github-api-version': '2026-03-10',
      ...(token && { authorization: `Bearer ${token}` }),
    }
    const response = await fetch(url, { headers, signal })
    if (response.status === 404) return []
    if (!response.ok) throw new Error(explain(response, token))
    const { attestations } = JSON.parse((await read(response)).toString())
    return attestations.map((attestation: { bundle_url: string }) => attestation.bundle_url)
  })

/** Pre-signed URL on another host: the token must not be sent. */
export const downloadBundle = (url: string, { fetch, signal }: Connection) =>
  asking(async (): Promise<unknown> => {
    if (!url.startsWith('https://')) throw new Error(`the bundle link is not https: ${url}`)
    const response = await fetch(url, { redirect: 'error', signal })
    if (!response.ok) throw new Error(`the bundle download was answered with status ${response.status}`)
    return JSON.parse(decompress(await read(response), MAX_BYTES).toString())
  })

async function asking<T>(question: () => Promise<T>): Promise<T> {
  try {
    return await question()
  } catch (error) {
    throw new Refusal('lookup', `GitHub could not be asked: ${reason(error)}`)
  }
}

function explain({ status, headers }: Response, token: string | undefined) {
  if (headers.get('x-ratelimit-remaining') === '0') {
    const reset = new Date(Number(headers.get('x-ratelimit-reset')) * 1000).toISOString()
    return `the rate limit is used up until ${reset}${token ? '' : ', set GITHUB_TOKEN to raise it from 60 to 5000 an hour'}`
  }
  return status === 401 ? 'it does not accept the token in GITHUB_TOKEN' : `it answered with status ${status}`
}

async function read(response: Response): Promise<Buffer> {
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of response.body ?? []) {
    size += chunk.length
    if (size > MAX_BYTES) throw new Error(`the answer is larger than ${MAX_BYTES} bytes`)
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}
