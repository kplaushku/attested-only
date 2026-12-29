import assert from 'node:assert/strict'
import { test } from 'node:test'
import { decompress } from '../src/snappy.ts'
import { fixture, uvBlob } from './support.ts'

test('decodes a bundle as GitHub stores it', () => {
  assert.deepEqual(JSON.parse(decompress(uvBlob, 20_000).toString()), fixture('uv-image').bundle)
})

test('a copy may overlap the bytes it produces', () => {
  const copies = [
    [0b000_000_01, 2],
    [0b000011_10, 2, 0],
    [0b000011_11, 2, 0, 0, 0],
  ]
  for (const copy of copies)
    assert.equal(decompress(Buffer.from([7, 2 << 2, ...Buffer.from('xab'), ...copy]), 7).toString(), 'xababab')
})

test('refuses data that is cut short, corrupt or too large', () => {
  for (let length = 0; length < uvBlob.length; length += 7)
    assert.throws(() => decompress(uvBlob.subarray(0, length), 20_000), /corrupt/, `cut at ${length}`)
  const corrupt = {
    'more data than announced': [1, 1 << 2, 65, 65],
    'a copy from before the start': [4, 0, 65, 0b000_000_01, 2],
    'a copy from nowhere': [5, 0, 65, 0b000_000_01, 0],
    'an endless length': [0xff, 0xff, 0xff, 0xff, 0xff, 1],
  }
  for (const [name, bytes] of Object.entries(corrupt))
    assert.throws(() => decompress(Buffer.from(bytes), 100), /corrupt/, name)
  assert.throws(
    () => decompress(Buffer.from([0xff, 0xff, 0xff, 0xff, 0x0f, 0, 65]), 1_000),
    /expands to 4294967295 bytes/,
  )
})
