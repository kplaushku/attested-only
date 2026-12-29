import type { Verifier } from '@sigstore/verify'
import { downloadBundle, type Fetch, listAttestations } from './github.ts'
import { parseImage } from './image.ts'
import { matches, type Policy, type Rule } from './policy.ts'
import { authenticate, type Builder, checkBuilder, checkStatement } from './provenance.ts'
import { CHECKS, Refusal } from './refusal.ts'

// attestations can be deleted, so admissions expire
const REMEMBER_ADMITTED = 24 * 60 * 60 * 1_000
// the attestation may be published right after the image
const REMEMBER_REFUSED = 10_000
const INDEX = 'If the image has several platforms, use the digest of its index.'

export type GateOptions = {
  policy: Policy
  verifier: Verifier
  token?: string | undefined
  fetch?: Fetch
  patience?: number
}

export class Gate {
  verifier: Verifier
  readonly #policy: Policy
  readonly #github: { fetch: Fetch; token: string | undefined }
  readonly #patience: number
  readonly #verdicts = new Map<string, Promise<Builder>>()

  constructor({ policy, verifier, token, fetch = globalThis.fetch, patience = 8_000 }: GateOptions) {
    this.verifier = verifier
    this.#policy = policy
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
    return this.#recall(rule, digest)
  }

  #recall(rule: Rule, digest: string): Promise<Builder> {
    // a digest can be valid for one rule and not for another
    const key = `${rule.image} ${digest}`
    const known = this.#verdicts.get(key)
    if (known) return known
    const verdict = this.#verify(rule, digest)
    this.#verdicts.set(key, verdict)
    const forget = (after: number) => void setTimeout(() => this.#verdicts.delete(key), after).unref()
    verdict.then(
      () => forget(REMEMBER_ADMITTED),
      () => forget(REMEMBER_REFUSED),
    )
    return verdict
  }

  async #verify(rule: Rule, digest: string): Promise<Builder> {
    const github = { ...this.#github, signal: AbortSignal.timeout(this.#patience) }
    let closest: Refusal | undefined
    for (const url of await listAttestations(rule.repository, digest, github)) {
      try {
        const attestation = authenticate(this.verifier, await downloadBundle(url, github))
        checkBuilder(rule, attestation.builder)
        checkStatement(digest, attestation)
        return attestation.builder
      } catch (error) {
        if (!(error instanceof Refusal)) throw error
        if (!closest || CHECKS.indexOf(error.check) > CHECKS.indexOf(closest.check)) closest = error
      }
    }
    const nothing = `GitHub has no build provenance from ${rule.repository} for this digest. ${INDEX}`
    throw closest ?? new Refusal('attestation', nothing)
  }
}
