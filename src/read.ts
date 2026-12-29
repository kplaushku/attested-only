export class TooLarge extends Error {}

export async function readAtMost(limit: number, stream: AsyncIterable<Uint8Array> | null): Promise<Buffer> {
  const chunks: Uint8Array[] = []
  let size = 0
  for await (const chunk of stream ?? []) {
    size += chunk.length
    if (size > limit) throw new TooLarge(`larger than the ${limit} bytes allowed`)
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}
