import { bundleFromJSON } from '@sigstore/bundle'
import { ASN1Obj } from '@sigstore/core'
import { toSignedEntity, toTrustMaterial, Verifier } from '@sigstore/verify'
import { matches, type Rule } from './policy.ts'
import { type Check, reason, Refusal } from './refusal.ts'

export const PREDICATE_TYPE = 'https://slsa.dev/provenance/v1'
const PAYLOAD_TYPE = 'application/vnd.in-toto+json'
const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1'
const ISSUER = 'https://token.actions.githubusercontent.com'

/** Claims from the signing certificate, set by Fulcio from the GitHub OIDC token. */
export type Builder = Partial<
  Record<'identity' | 'issuer' | 'runner' | 'repository' | 'commit' | 'ref' | 'trigger' | 'run', string>
>

export type Attestation = { builder: Builder; payloadType: string; payload: Buffer }

export const createVerifier = (root: Parameters<typeof toTrustMaterial>[0]) =>
  new Verifier(toTrustMaterial(root), { ctlogThreshold: 1, tlogThreshold: 1, timestampThreshold: 1 })

export function authenticate(verifier: Verifier, json: unknown): Attestation {
  try {
    const bundle = bundleFromJSON(json)
    if (bundle.content.$case !== 'dsseEnvelope') throw new Error('it holds a bare signature, not a signed statement')
    const { identity } = verifier.verify(toSignedEntity(bundle))
    // https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md
    const extension = (id: number) => {
      const found = identity?.oids?.find(({ oid }) => oid?.id.join('.') === `1.3.6.1.4.1.57264.1.${id}`)
      return found && ASN1Obj.parseBuffer(Buffer.from(found.value)).value.toString()
    }
    const builder = {
      identity: identity?.subjectAlternativeName,
      issuer: extension(8),
      runner: extension(11),
      repository: extension(12),
      commit: extension(13),
      ref: extension(14),
      trigger: extension(20),
      run: extension(21),
    }
    const { payloadType, payload } = bundle.content.dsseEnvelope
    return { builder, payloadType, payload }
  } catch (error) {
    throw new Refusal('signature', `the attestation does not verify: ${reason(error)}`)
  }
}

export function checkBuilder(rule: Rule, builder: Builder): void {
  const source = `https://github.com/${rule.repository}`
  // full match, a prefix would also accept release.yml.yml
  const shared = rule.workflow.includes('@')
  const workflow = shared ? `https://github.com/${rule.workflow}` : `${source}/${rule.workflow}@${builder.ref}`
  const expected: [Check, string | undefined, string[]][] = [
    ['issuer', builder.issuer, [ISSUER]],
    ['repository', builder.repository, [source]],
    ['workflow', builder.identity, [workflow]],
    ['ref', builder.ref, rule.refs],
    ['trigger', builder.trigger, rule.triggers],
    ['runner', builder.runner, rule.runners],
  ]
  for (const [check, found, allowed] of expected)
    if (found === undefined || !allowed.some((pattern) => matches(pattern, found)))
      throw new Refusal(check, `the certificate says ${found}, the policy allows ${allowed.join(' or ')}`)
}

export function checkStatement(digest: string, { payloadType, payload }: Attestation): void {
  let statement: { _type?: unknown; predicateType?: unknown; subject?: unknown } | null = null
  try {
    if (payloadType === PAYLOAD_TYPE) statement = JSON.parse(payload.toString())
  } catch {}
  if (statement?._type !== STATEMENT_TYPE || statement.predicateType !== PREDICATE_TYPE)
    throw new Refusal(
      'predicate',
      `the attestation is ${statement?.predicateType ?? payloadType}, not ${PREDICATE_TYPE}`,
    )

  const subjects = Array.isArray(statement.subject) ? statement.subject : []
  const digests = subjects.map((subject) => `sha256:${subject?.digest?.sha256}`)
  if (!digests.includes(digest))
    throw new Refusal('subject', `the attestation is about ${digests[0] ?? 'nothing'}, not about this image`)
}
