/** Usage: node bench/latency.ts */
import { readFileSync } from 'node:fs'
import { getTrustedRoot } from '@sigstore/tuf'
import { Gate } from '../src/gate.ts'
import { parsePolicy } from '../src/policy.ts'
import { authenticate, checkBuilder, checkStatement, createVerifier } from '../src/provenance.ts'
import { uv } from '../test/rules.ts'
import { fixture } from '../test/support.ts'
import { startWebhook } from '../test/webhook.ts'

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8')
const images = read('images.txt').trim().split('\n')
const policy = parsePolicy(read('../examples/policy.yaml'))
const verifier = createVerifier(await getTrustedRoot())
const gate = new Gate({ policy, verifier, token: process.env.GITHUB_TOKEN })
const webhook = await startWebhook({ after: () => {} }, gate, policy)

async function ask(image: string) {
  const { response } = await webhook.submit({ object: { spec: { containers: [{ name: 'uv', image }] } } })
  if (!response.allowed) throw new Error(response.status?.message)
}

async function measure(what: string, times: number, action: (i: number) => unknown) {
  const samples: number[] = []
  for (let i = 0; i < times; i++) {
    const start = performance.now()
    await action(i)
    samples.push(performance.now() - start)
  }
  samples.sort((a, b) => a - b)
  const at = (share: number) => samples[Math.ceil(share * times) - 1]!.toFixed(1)
  console.log(`| ${what} | ${times} | ${at(0.5)} ms | ${at(0.95)} ms | ${at(1)} ms |`)
}

const { digest, bundle } = fixture('uv-image')
const verify = () => {
  const attestation = authenticate(verifier, bundle)
  checkBuilder(uv, attestation.builder)
  checkStatement(digest, attestation)
}

console.log('| Answer | Reviews | Median | 95% within | Slowest |\n|---|---|---|---|---|')
await measure('first time an image is seen', images.length, (i) => ask(images[i]!))
await measure('image already verified', 2_000, (i) => ask(images[i % images.length]!))
await measure('of the first, the cryptography alone', 200, verify)
process.exit()
