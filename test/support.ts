import { readFileSync } from 'node:fs'
import { TrustedRoot } from '@sigstore/protobuf-specs'
import { Gate, type GateOptions } from '../src/gate.ts'
import type { Rule } from '../src/policy.ts'
import { createVerifier } from '../src/provenance.ts'
import { Refusal } from '../src/refusal.ts'

type Bundle = {
  mediaType: string
  verificationMaterial: { certificate: { rawBytes: string }; tlogEntries: Record<string, unknown>[] }
  dsseEnvelope: { payload: string; payloadType: string; signatures: { sig: string }[] }
}
export type Fixture = { image: string; repository: string; digest: string; fetched: string; bundle: Bundle }

const read = (name: string) => readFileSync(new URL(`fixtures/${name}`, import.meta.url))
export const fixture = (name: string): Fixture => JSON.parse(read(`${name}.json`).toString())
export const uvBlob = read('uv-image.json.sn')

export const verifier = createVerifier(TrustedRoot.fromJSON(JSON.parse(read('trusted-root.json').toString())))

export function compress(data: Buffer): Buffer {
  const header: number[] = []
  for (let rest = data.length; ; rest >>= 7) {
    header.push(rest > 0x7f ? (rest & 0x7f) | 0x80 : rest)
    if (rest <= 0x7f) break
  }
  const size = Buffer.alloc(4)
  size.writeUInt32LE(data.length - 1)
  return Buffer.concat([Buffer.from([...header, 63 << 2]), size, data])
}

export function fakeGitHub(answers: Record<string, unknown[]>) {
  const requests: { url: string; headers: Record<string, string> }[] = []
  const fetch = async (url: string, { headers = {} }: RequestInit) => {
    requests.push({ url, headers: headers as Record<string, string> })
    const { hostname, pathname } = new URL(url)
    const [digest = '', index = ''] = pathname.split('/').slice(hostname === 'api.github.com' ? -1 : -2)
    const bundles = answers[digest]
    if (hostname === 'bundles.example')
      return new Response(new Uint8Array(compress(Buffer.from(JSON.stringify(bundles?.[Number(index)])))))
    if (!bundles) return Response.json({ message: 'Not Found', status: '404' }, { status: 404 })
    return Response.json({
      attestations: bundles.map((_, i) => ({ bundle_url: `https://bundles.example/${digest}/${i}` })),
    })
  }
  return { fetch, requests }
}

export const createGate = (images: Rule[], options: Partial<GateOptions> = {}) =>
  new Gate({ policy: { images, exemptNamespaces: [] }, verifier, ...options })

export async function refusalOf(decision: Promise<unknown>): Promise<Refusal | undefined> {
  try {
    await decision
    return undefined
  } catch (error) {
    if (error instanceof Refusal) return error
    throw error
  }
}
