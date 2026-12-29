export type ImageReference = { name: string; digest?: string }

const COMPONENT = '[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*'
const HOST = '[a-z0-9.-]+(?::[0-9]+)?'
const REFERENCE = new RegExp(
  `^(?<name>(?:${HOST}/)?${COMPONENT}(?:/${COMPONENT})*)(?::\\w[\\w.-]{0,127})?(?:@(?<digest>[a-z0-9]+:[a-f0-9]+))?$`,
)

/**
 * Splits an image reference the way container runtimes do, so that the name the policy sees is the name that is pulled:
 * `nginx` is `docker.io/library/nginx`. Returns undefined when the text is not a valid reference.
 */
export function parseImage(image: string): ImageReference | undefined {
  const { name, digest } = REFERENCE.exec(image)?.groups ?? {}
  if (!name) return undefined
  const [first = '', ...rest] = name.split('/')
  const hasHost = rest.length > 0 && (/[.:]/.test(first) || first === 'localhost')
  const host = hasHost ? first.replace(/^index\.docker\.io$/, 'docker.io') : 'docker.io'
  const path = hasHost ? rest.join('/') : name
  const official = host === 'docker.io' && !path.includes('/')
  return { name: `${host}/${official ? 'library/' : ''}${path}`, digest }
}
