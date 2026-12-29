import type { Gate } from './gate.ts'
import { Refusal } from './refusal.ts'

export async function check(gate: Gate, images: string[], print: (line: string) => void): Promise<boolean> {
  const detail = (name: string, value = '') => print(`  ${name.padEnd(12)}${value}`)
  let admitted = true
  for (const image of images) {
    try {
      const { identity, commit, trigger, runner, run } = await gate.decide(image)
      print(`admitted  ${image}`)
      detail('workflow', identity)
      detail('commit', commit)
      detail('trigger', trigger)
      detail('runner', runner)
      detail('run', run)
    } catch (error) {
      if (!(error instanceof Refusal)) throw error
      admitted = false
      print(`refused   ${image}`)
      detail(error.check, error.message)
    }
  }
  return admitted
}
