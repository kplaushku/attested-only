import type { Verifier } from '@sigstore/verify'
import { downloadBundle, type Fetch, listAttestations } from './github.ts'
import { parseImage } from './image.ts'
import { matches, type Policy, type Rule } from './policy.ts'
import { authenticate, type Builder, checkBuilder, checkStatement } from './provenance.ts'
import { CHECKS, Refusal } from './refusal.ts'

const INDEX = 'If the image has several platforms, use the digest of its index.'

export type GateOptions = {
  policy: Policy
  verifier: Verifier
  token?: string | undefined
  fetch?: Fetch
  patience?: number
}

export class Gate {
  readonly #policy: Policy
  readonly #verifier: Verifier
  readonly #github: { fetch: Fetch; token: string | undefined }
  readonly #patience: number

  constructor({ policy, verifier, token, fetch = globalThis.fetch, patience = 8_000 }: GateOptions) {
    this.#policy = policy
    this.#verifier = verifier
    this.#github = { fetch, token }
    this.#patience = patience
  }

  async decide(image: string): Promise<Builder> {
    const reference = parseImage(image)
    if (!reference) throw new Refusal('reference', `${JSON.stringify(image.slice(0, 200))} is not an image reference`)
    const rule = this.#policy.images.find((candidate) => matches(candidate.image, reference.name))
    if (!rule) throw new Refusal('rule', `the policy has no rule for ${reference.name}`)
    const { digest = '' } = reference
    if (!/^sha256:[a-f0-9]{64}$/.test(digest))
      throw new Refusal('digest', `a tag can move after it was checked, pin the image as ${reference.name}@sha256:...`)
    return this.#verify(rule, digest)
  }

  async #verify(rule: Rule, digest: string): Promise<Builder> {
    const github = { ...this.#github, signal: AbortSignal.timeout(this.#patience) }
    let closest: Refusal | undefined
    for (const url of await listAttestations(rule.repository, digest, github)) {
      try {
        const attestation = authenticate(this.#verifier, await downloadBundle(url, github))
        checkBuilder(rule, attestation.builder)
        checkStatement(digest, attestation)
        return attestation.builder
      } catch (error) {
        if (!(error instanceof Refusal)) throw error
        if (!closest || CHECKS.indexOf(error.check) > CHECKS.indexOf(closest.check)) closest = error
      }
    }
    throw closest ?? new Refusal('attestation', `GitHub has no build provenance from ${rule.repository} for this digest. ${INDEX}`)
  }
}
