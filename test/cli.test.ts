import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { check } from '../src/check.ts'
import { authentik, uv } from './rules.ts'
import { createGate, fakeGitHub, fixture } from './support.ts'

const run = (...options: string[]) => {
  const cwd = fileURLToPath(new URL('..', import.meta.url))
  return spawnSync(process.execPath, ['src/cli.ts', ...options], { cwd, encoding: 'utf8' })
}

test('check prints who built an image, or which check failed', async () => {
  const main = fixture('uv-image')
  const next = fixture('authentik-next')
  const gate = createGate([uv, authentik], fakeGitHub({ [main.digest]: [main.bundle], [next.digest]: [next.bundle] }))
  const lines: string[] = []
  const good = `${uv.image}@${main.digest}`
  const bad = `${authentik.image}@${next.digest}`
  assert.equal(await check(gate, [good, bad], (line) => lines.push(line)), false)
  assert.deepEqual(lines, [
    `admitted  ${good}`,
    '  workflow    https://github.com/astral-sh/uv/.github/workflows/publish-docker-image.yml@refs/heads/main',
    '  commit      5fa93ac02c84eea0a6dd6eb672562b94d79a75a6',
    '  trigger     workflow_dispatch',
    '  runner      github-hosted',
    '  run         https://github.com/astral-sh/uv/actions/runs/50172925395/attempts/1',
    `refused   ${bad}`,
    '  ref         the certificate says refs/heads/next, the policy allows refs/heads/main',
  ])
  assert.equal(await check(gate, [good], () => {}), true)
})

test('mistakes on the command line exit with 2 and say what to do', () => {
  const mistakes: [string[], RegExp][] = [
    [[], /expected the command check or serve\n\nUsage:/],
    [['verify'], /expected the command check or serve/],
    [['check', 'nginx'], /--policy is missing/],
    [['check', '--policy', 'examples/policy.yaml'], /at least one image/],
    [['check', '--polcy', 'examples/policy.yaml', 'nginx'], /Unknown option '--polcy'/],
    [['serve', '--policy', 'examples/policy.yaml'], /serve needs --tls/],
    [['serve', '--policy', 'examples/policy.yaml', '--tls', '.', '--port', 'https'], /numeric --port/],
    [['check', '--policy', 'missing.yaml', 'nginx'], /^ENOENT.*missing\.yaml'\n$/],
    [
      ['check', '--policy', 'package.json', 'nginx'],
      /^The policy cannot be used\. the policy: unknown key name, expected images, exemptNamespaces\n$/,
    ],
  ]
  for (const [options, message] of mistakes) {
    const { status, stdout, stderr } = run(...options)
    assert.equal(status, 2, options.join(' '))
    assert.equal(stdout, '')
    assert.match(stderr, message)
  }
  assert.match(run('--help').stdout, /^Usage:/)
})
