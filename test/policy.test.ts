import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { matches, PolicyError, parsePolicy } from '../src/policy.ts'
import { authentik, evergreen, uv } from './rules.ts'

const yaml = (rule: object, ...more: object[]) => JSON.stringify({ images: [rule, ...more] })

test('reads the example policy', () => {
  const policy = parsePolicy(readFileSync(new URL('../examples/policy.yaml', import.meta.url), 'utf8'))
  const self = {
    image: 'ghcr.io/kplaushku/attested-only/webhook',
    repository: 'kplaushku/attested-only',
    workflow: '.github/workflows/release.yml',
    refs: ['refs/tags/v*'],
    triggers: ['push'],
    runners: ['github-hosted'],
  }
  assert.deepEqual(policy, { images: [uv, authentik, self], exemptNamespaces: [] })
})

test('a pattern is an exact value or a prefix', () => {
  assert.ok(matches('refs/heads/main', 'refs/heads/main'))
  assert.ok(!matches('refs/heads/main', 'refs/heads/main-2'))
  assert.ok(matches('refs/tags/v*', 'refs/tags/v1.2.0'))
  assert.ok(!matches('refs/tags/v*', 'refs/heads/v1'))
  assert.ok(!matches('ghcr.io/acme/*', 'ghcr.io/acme-evil/api'))
})

test('a policy that is not fully understood is an error, and the error names the place', () => {
  const { refs, ...withoutRefs } = uv
  const mistakes: [string, RegExp][] = [
    ['', /the policy: expected the keys images, exemptNamespaces/],
    ['images: []', /images: expected a list with at least one rule/],
    ['images: [', /not valid YAML/],
    ['{ images: [], images: [] }', /not valid YAML.*unique/],
    [JSON.stringify({ images: [uv], exemptNamespace: ['kube-system'] }), /unknown key exemptNamespace/],
    [JSON.stringify({ images: [uv], exemptNamespaces: 'kube-system' }), /exemptNamespaces: expected a list/],
    [JSON.stringify({ images: [uv], exemptNamespaces: [2026] }), /exemptNamespaces: expected a list/],
    [yaml({ ...uv, branch: 'main' }), /images\[0\]: unknown key branch/],
    [yaml(authentik, withoutRefs), /images\[1\]\.refs: expected .*, got nothing/],
    [yaml({ ...uv, refs: [] }), /images\[0\]\.refs/],
    [yaml({ ...uv, refs: 'refs/heads/main' }), /images\[0\]\.refs/],
    [yaml({ ...uv, refs: ['main'] }), /images\[0\]\.refs.*got \["main"\]/],
    [yaml({ ...uv, refs: ['refs/*'] }), /images\[0\]\.refs/],
    [yaml({ ...uv, refs: ['refs/*/main'] }), /images\[0\]\.refs/],
    [yaml({ ...uv, repository: 'https://github.com/astral-sh/uv' }), /images\[0\]\.repository/],
    [yaml({ ...uv, workflow: 'release.yml' }), /images\[0\]\.workflow/],
    [yaml({ ...uv, workflow: '.github/workflows/release.yml@refs/heads/main' }), /images\[0\]\.workflow/],
    [yaml({ ...evergreen, workflow: evergreen.workflow.replace(/@.*/, '') }), /images\[0\]\.workflow/],
    [yaml({ ...evergreen, workflow: evergreen.workflow.replace(/@.*/, '@') }), /images\[0\]\.workflow/],
    [yaml({ ...evergreen, workflow: `https://github.com/${evergreen.workflow}` }), /images\[0\]\.workflow/],
    [yaml({ ...uv, runners: ['any'] }), /images\[0\]\.runners/],
    [yaml({ ...uv, triggers: ['*'] }), /images\[0\]\.triggers/],
    [yaml({ ...uv, image: 'nginx' }), /images\[0\]\.image/],
    [yaml({ ...uv, image: 'docker.io/nginx' }), /images\[0\]\.image/],
    [yaml({ ...uv, image: 'ghcr.io/astral-sh/uv:latest' }), /images\[0\]\.image/],
    [yaml({ ...uv, image: 'ghcr.io/astral-sh/u*' }), /images\[0\]\.image/],
  ]
  for (const [text, message] of mistakes)
    assert.throws(
      () => parsePolicy(text),
      (error) => error instanceof PolicyError && message.test(error.message),
      text,
    )
  assert.ok(refs)
})

test('a workflow of another repository is written with its ref', () => {
  for (const ref of ['3e055d5fc59e62419fb3103d96fd116ddcf89c8c', 'refs/tags/v2', 'refs/tags/v*', '*']) {
    const rule = { ...evergreen, workflow: evergreen.workflow.replace(/@.*/, `@${ref}`) }
    assert.deepEqual(parsePolicy(yaml(rule)).images, [rule])
  }
})

test('two rules for one image are an error in either order', () => {
  const wide = { ...uv, image: 'ghcr.io/astral-sh/*' }
  for (const [first, second] of [
    [wide, uv],
    [uv, wide],
    [uv, uv],
    [wide, { ...uv, image: 'ghcr.io/astral-sh/team/*' }],
  ])
    assert.throws(() => parsePolicy(yaml(first!, second!)), /images\[1\]\.image: .* overlaps/)
  assert.equal(parsePolicy(yaml(wide, { ...uv, image: 'ghcr.io/astral-sh-2/*' })).images.length, 2)
})
