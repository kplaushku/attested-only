const corrupt = () => new Error('corrupt snappy data')

/** Decodes a raw snappy block, the format of GitHub's attestation bundles. */
export function decompress(input: Uint8Array, maxLength: number): Buffer {
  let at = 0
  const byte = () => {
    const value = input[at++]
    if (value === undefined) throw corrupt()
    return value
  }
  const littleEndian = (bytes: number) => {
    let value = 0
    for (let i = 0; i < bytes; i++) value += byte() * 2 ** (8 * i)
    return value
  }

  let length = 0
  for (let shift = 0, more = true; more; shift += 7) {
    if (shift > 28) throw corrupt()
    const next = byte()
    length += (next & 0x7f) * 2 ** shift
    more = next > 0x7f
  }
  if (length > maxLength) throw new Error(`snappy data expands to ${length} bytes, more than the ${maxLength} allowed`)

  const output = Buffer.alloc(length)
  let end = 0
  while (at < input.length) {
    const tag = byte()
    const kind = tag & 3
    if (kind === 0) {
      const short = tag >> 2
      const size = (short < 60 ? short : littleEndian(short - 59)) + 1
      if (at + size > input.length || end + size > length) throw corrupt()
      output.set(input.subarray(at, at + size), end)
      at += size
      end += size
    } else {
      const size = kind === 1 ? ((tag >> 2) & 7) + 4 : (tag >> 2) + 1
      const offset = kind === 1 ? (tag >> 5) * 256 + byte() : littleEndian(kind === 2 ? 2 : 4)
      if (offset === 0 || offset > end || end + size > length) throw corrupt()
      for (let i = 0; i < size; i++, end++) output[end] = output[end - offset]!
    }
  }
  if (end !== length) throw corrupt()
  return output
}
