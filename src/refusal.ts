export const CHECKS = [
  'reference',
  'rule',
  'digest',
  'lookup',
  'attestation',
  'signature',
  'issuer',
  'repository',
  'workflow',
  'ref',
  'trigger',
  'runner',
  'predicate',
  'subject',
] as const

export type Check = (typeof CHECKS)[number]

export class Refusal extends Error {
  readonly check: Check

  constructor(check: Check, message: string) {
    super(message)
    this.check = check
  }
}

export function reason(error: unknown): string {
  const { message, cause } = error as Error
  return cause instanceof Error ? `${message}, ${cause.message}` : message
}
