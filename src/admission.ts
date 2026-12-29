import type { Gate } from './gate.ts'
import type { Policy } from './policy.ts'
import { type Check, Refusal } from './refusal.ts'

const MAX_IMAGES = 50

type Container = { name?: unknown; image?: unknown }
type Pod = {
  metadata?: { name?: string; generateName?: string }
  spec?: {
    containers?: Container[]
    initContainers?: Container[]
    ephemeralContainers?: Container[]
    volumes?: { name?: unknown; image?: { reference?: unknown } }[]
  }
}

export type AdmissionRequest = {
  uid: string
  operation?: string
  namespace?: string
  subResource?: string
  resource?: { group?: string; resource?: string }
  userInfo?: { username?: string }
  object?: Pod | null
  oldObject?: Pod | null
}

type Decision =
  | { image: string; admitted: true; commit: string | undefined; run: string | undefined }
  | { image: string; admitted: false; check: Check; reason: string }
export type Verdict = { allowed: boolean; note?: string; images: Decision[] }

function placesOf(pod: Pod | null | undefined): { key: string; image: string }[] {
  const { containers, initContainers = [], ephemeralContainers = [], volumes = [] } = pod?.spec ?? {}
  if (!Array.isArray(containers)) throw new TypeError('it has no list of containers')
  const mounted = volumes
    .filter(({ image }) => image)
    .map(({ name, image }) => ({ name: `volume ${name}`, image: image?.reference }))
  return [...initContainers, ...containers, ...ephemeralContainers, ...mounted].map(({ name, image }) => {
    if (typeof image !== 'string') throw new TypeError(`${name} has no image`)
    return { key: `${name} ${image}`, image }
  })
}

export async function review(gate: Gate, { exemptNamespaces }: Policy, request: AdmissionRequest): Promise<Verdict> {
  // from the request, the metadata of the pod is user input
  const { namespace = '', operation, resource, object, oldObject } = request
  if (exemptNamespaces.includes(namespace))
    return { allowed: true, note: `namespace ${namespace} is exempt`, images: [] }

  let places: ReturnType<typeof placesOf>
  try {
    if (resource?.group !== '' || resource.resource !== 'pods') throw new TypeError('it is not a pod')
    places = placesOf(object)
    // unchanged containers are skipped, so labels can be edited while GitHub is down
    if (operation === 'UPDATE') {
      const running = new Set(placesOf(oldObject).map(({ key }) => key))
      places = places.filter(({ key }) => !running.has(key))
    }
  } catch (error) {
    const note = `this webhook only reviews pods, and cannot read this object: ${(error as Error).message}`
    return { allowed: false, note, images: [] }
  }

  const decide = async (image: string): Promise<Decision> => {
    try {
      const { commit, run } = await gate.decide(image)
      return { image, admitted: true, commit, run }
    } catch (error) {
      if (!(error instanceof Refusal)) throw error
      return { image, admitted: false, check: error.check, reason: error.message }
    }
  }
  const different = [...new Set(places.map(({ image }) => image))]
  if (different.length > MAX_IMAGES) {
    const note = `the pod names ${different.length} different images, this webhook accepts up to ${MAX_IMAGES}`
    return { allowed: false, note, images: [] }
  }
  const images = await Promise.all(different.map(decide))
  return { allowed: images.every(({ admitted }) => admitted), images }
}

export function explain({ note, images }: Verdict): string {
  const refusals = images.filter((decision) => !decision.admitted)
  const lines = refusals.map(({ image, check, reason }) =>
    check === 'reference' ? reason : `${image} fails the ${check} check: ${reason}`,
  )
  return note ?? lines.join('\n')
}
