#!/usr/bin/env node
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { getTrustedRoot } from '@sigstore/tuf'
import { check } from './check.ts'
import { Gate } from './gate.ts'
import { PolicyError, parsePolicy } from './policy.ts'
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

class UsageError extends Error {}

async function main(): Promise<void> {
  const { values, positionals } = readArguments()
  const [command, ...images] = positionals
  if (values.help) return console.log(USAGE)
  if (command !== 'check' && command !== 'serve') throw new UsageError('expected the command check or serve')
  if (!values.policy) throw new UsageError('--policy is missing')

  const policy = parsePolicy(readFileSync(values.policy, 'utf8'))
  if (command === 'check' && images.length === 0) throw new UsageError('expected at least one image')
  if (command === 'serve' && (!values.tls || !/^\d{1,5}$/.test(values.port))) throw new UsageError('serve needs --tls and a numeric --port')

  const loadVerifier = async () => createVerifier(await getTrustedRoot())
  const gate = new Gate({ policy, verifier: await loadVerifier(), token: process.env.GITHUB_TOKEN })
  if (command === 'check') {
    process.exitCode = (await check(gate, images, console.log)) ? 0 : 1
    return
  }

  const log = (record: object) => console.log(JSON.stringify(record))
  const server = createWebhook({ gate, policy, tls: values.tls!, log })
  const refresh = async () => {
    try {
      gate.verifier = await loadVerifier()
    } catch (error) {
      log({ time: new Date(), error: `Sigstore's keys could not be refreshed, the old ones stay in use: ${reason(error)}` })
    }
  }
  setInterval(refresh, DAY).unref()
  process.on('SIGTERM', () => server.close(() => process.exit()))
  await once(server.listen(Number(values.port)), 'listening')
  log({ time: new Date(), note: `listening on port ${values.port}, ${policy.images.length} rules, ${process.env.GITHUB_TOKEN ? 'with' : 'without'} a GitHub token` })
}

function readArguments() {
  try {
    const text = { type: 'string' } as const
    const options = { policy: text, tls: text, port: { ...text, default: '8443' }, help: { type: 'boolean', short: 'h' } } as const
    return parseArgs({ options, allowPositionals: true })
  } catch (error) {
    throw new UsageError((error as Error).message)
  }
}

try {
  await main()
} catch (error) {
  process.exitCode = 2
  if (error instanceof UsageError) console.error(`${error.message}\n\n${USAGE}`)
  else if (error instanceof PolicyError) console.error(`The policy cannot be used. ${error.message}`)
  else console.error((error as { code?: string }).code ? reason(error) : error)
}
