import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseImage } from '../src/image.ts'

const digest = `sha256:${'a'.repeat(64)}`

test('names are completed the way a container runtime completes them', () => {
  const names = {
    nginx: 'docker.io/library/nginx',
    'nginx:1.29': 'docker.io/library/nginx',
    'grafana/grafana': 'docker.io/grafana/grafana',
    'docker.io/nginx': 'docker.io/library/nginx',
    'index.docker.io/library/nginx': 'docker.io/library/nginx',
    'localhost/app': 'localhost/app',
    'registry:5000/team/app:v1': 'registry:5000/team/app',
    [`ghcr.io/astral-sh/uv:0.9@${digest}`]: 'ghcr.io/astral-sh/uv',
  }
  for (const [image, name] of Object.entries(names)) assert.equal(parseImage(image)?.name, name, image)
})

test('the digest is kept and the tag is dropped', () => {
  assert.equal(parseImage(`ghcr.io/astral-sh/uv:0.9@${digest}`)?.digest, digest)
  assert.equal(parseImage('ghcr.io/astral-sh/uv:0.9')?.digest, undefined)
})

test('text that is not an image reference is not guessed at', () => {
  const invalid = [
    '',
    ' nginx',
    'nginx ',
    'NGINX',
    'ghcr.io//uv',
    'ghcr.io/uv@sha256',
    `uv@${digest}@${digest}`,
    'uv\n',
    'https://ghcr.io/uv',
  ]
  for (const image of invalid) assert.equal(parseImage(image), undefined, JSON.stringify(image))
})
