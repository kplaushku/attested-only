import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { DEFAULT_MIRROR_URL, getTrustedRoot } from '@sigstore/tuf'
import { check } from './check.ts'
import { Gate } from './gate.ts'
import { type Policy, PolicyError, parsePolicy } from './policy.ts'
import { createVerifier } from './provenance.ts'
import { reason } from './refusal.ts'
import { createWebhook } from './server.ts'

const USAGE = `Usage:
  attested-only check --policy <file> <image@sha256:...> [<image@sha256:...> ...]
  attested-only serve --policy <file> --tls <directory> [--port 8443]

check says who built each image. It exits with 0 if the policy admits all of them and with 1 if it refuses one.
serve answers admission reviews at https://<host>:<port>/validate, with the tls.crt and tls.key of the directory.

GITHUB_TOKEN is optional. Without it GitHub allows 60 lookups an hour from one address.`

const DAY = 24 * 60 * 60 * 1_000

class UserError extends Error {}

const usage = (problem: string) => new UserError(`${problem}\n\n${USAGE}`)

async function main(): Promise<void> {
  const { values, positionals } = readArguments()
  const [command, ...images] = positionals
  if (values.help) return console.log(USAGE)
  if (command !== 'check' && command !== 'serve') throw usage('expected the command check or serve')
  if (!values.policy) throw usage('--policy is missing')
  const policy = parsePolicy(readFileSync(values.policy, 'utf8'))

  if (command === 'serve') {
    if (!values.tls || !/^\d{1,5}$/.test(values.port)) throw usage('serve needs --tls and a numeric --port')
    return serve(policy, values.tls, Number(values.port))
  }
  if (images.length === 0) throw usage('expected at least one image')
  process.exitCode = (await check(await createGate(policy), images, console.log)) ? 0 : 1
}

async function serve(policy: Policy, tls: string, port: number): Promise<void> {
  const log = (record: object) => console.log(JSON.stringify(record))
  const gate = await createGate(policy)
  const refresh = async () => {
    try {
      gate.verifier = await loadVerifier()
    } catch (error) {
      log({ time: new Date(), error: reason(error), note: 'the keys that were loaded before stay in use' })
    }
  }
  setInterval(refresh, DAY).unref()

  const server = createWebhook({ gate, policy, tls, log })
  process.on('SIGTERM', () => server.close(() => process.exit()))
  await once(server.listen(port), 'listening')
  log({ time: new Date(), note: `listening on port ${port}`, rules: policy.images.length, token: Boolean(TOKEN) })
}

const TOKEN = process.env.GITHUB_TOKEN
const createGate = async (policy: Policy) => new Gate({ policy, verifier: await loadVerifier(), token: TOKEN })

async function loadVerifier() {
  try {
    return createVerifier(await getTrustedRoot())
  } catch (error) {
    throw new UserError(`the keys of Sigstore could not be loaded from ${DEFAULT_MIRROR_URL}`, { cause: error })
  }
}

function readArguments() {
  try {
    const text = { type: 'string' } as const
    const help = { type: 'boolean', short: 'h' } as const
    const options = { policy: text, tls: text, port: { ...text, default: '8443' }, help }
    return parseArgs({ options, allowPositionals: true })
  } catch (error) {
    throw usage((error as Error).message)
  }
}

try {
  await main()
} catch (error) {
  process.exitCode = 2
  if (error instanceof PolicyError) console.error(`The policy cannot be used. ${error.message}`)
  else console.error(error instanceof UserError || (error as { code?: string }).code ? reason(error) : error)
}
