import { parse } from 'yaml'
import { parseImage } from './image.ts'

export type Rule = {
  image: string
  repository: string
  workflow: string
  refs: string[]
  triggers: string[]
  runners: string[]
}

export type Policy = { images: Rule[]; exemptNamespaces: string[] }

export class PolicyError extends Error {}

export const matches = (pattern: string, value: string) =>
  pattern.endsWith('*') ? value.startsWith(pattern.slice(0, -1)) : value === pattern

const FILE = String.raw`\.github/workflows/[^/@\s]+\.ya?ml`
const like = (pattern: RegExp) => (text: string) => pattern.test(text)

function isFullImageName(pattern: string) {
  const name = pattern.replace(/\/\*$/, '/x')
  return parseImage(name)?.name === name
}

const FIELDS = {
  image: { list: false, valid: isFullImageName, example: 'ghcr.io/acme/api, or ghcr.io/acme/* for all below it' },
  repository: { list: false, valid: like(/^[\w.-]+\/[\w.-]+$/), example: 'acme/api' },
  workflow: {
    list: false,
    valid: like(new RegExp(String.raw`^(${FILE}|[\w.-]+/[\w.-]+/${FILE}@([^*\s]+\*?|\*))$`)),
    example: '.github/workflows/release.yml, or acme/shared/.github/workflows/build.yml@refs/tags/v2 for one of another repository',
  },
  refs: { list: true, valid: like(/^refs\/(heads|tags|pull)\/[^*\s]*\*?$/), example: '[refs/heads/main, refs/tags/v*]' },
  triggers: { list: true, valid: like(/^[a-z_]+$/), example: '[push, release]' },
  runners: { list: true, valid: like(/^(github|self)-hosted$/), example: '[github-hosted]' },
} satisfies Record<keyof Rule, { list: boolean; valid: (text: string) => boolean; example: string }>

export function parsePolicy(text: string): Policy {
  let document: unknown
  try {
    document = parse(text)
  } catch (error) {
    throw new PolicyError(`not valid YAML: ${(error as Error).message}`)
  }
  const { images, exemptNamespaces = [] } = record(document, 'the policy', ['images', 'exemptNamespaces'])
  if (!Array.isArray(images) || images.length === 0) throw new PolicyError('images: expected a list with at least one rule')
  if (!Array.isArray(exemptNamespaces) || !exemptNamespaces.every(like(/^[a-z0-9-]+$/)))
    throw new PolicyError('exemptNamespaces: expected a list of namespace names')

  const rules: Rule[] = []
  for (const [index, entry] of images.entries()) {
    const rule = parseRule(entry, `images[${index}]`)
    const other = rules.find(({ image }) => matches(image, rule.image) || matches(rule.image, image))
    if (other) throw new PolicyError(`images[${index}].image: ${rule.image} overlaps ${other.image}, and an image must have one rule`)
    rules.push(rule)
  }
  return { images: rules, exemptNamespaces }
}

function parseRule(value: unknown, where: string): Rule {
  const entry = record(value, where, Object.keys(FIELDS))
  for (const [key, { list, valid, example }] of Object.entries(FIELDS)) {
    const found = entry[key]
    const values = list ? found : [found]
    if (!Array.isArray(values) || values.length === 0 || !values.every((item) => typeof item === 'string' && valid(item)))
      throw new PolicyError(`${where}.${key}: expected something like ${example}, got ${JSON.stringify(found) ?? 'nothing'}`)
  }
  return entry as Rule
}

function record(value: unknown, where: string, keys: string[]): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw new PolicyError(`${where}: expected the keys ${keys.join(', ')}`)
  const unknown = Object.keys(value).find((key) => !keys.includes(key))
  if (unknown !== undefined) throw new PolicyError(`${where}: unknown key ${unknown}, expected ${keys.join(', ')}`)
  return value as Record<string, unknown>
}
