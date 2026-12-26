import { beforeEach, expect, it, vi } from 'vitest'
import { getHistory, saveEvent } from '../src/background/storage'
import type { ThreatEvent } from '../src/types'

const event = (id: string): ThreatEvent => ({ id, eventType: 'url_threat', domain: 'a.test', url: 'https://a.test/', riskScore: 60, riskLevel: 'HIGH', timestamp: 0 })
let data: Record<string, unknown>
const later = () => new Promise((r) => setTimeout(r, 1))

beforeEach(() => {
  data = {}
  vi.stubGlobal('chrome', {
    storage: {
      local: {
        get: async (k: string) => (await later(), structuredClone({ [k]: data[k] })),
        set: async (v: object) => (await later(), void Object.assign(data, structuredClone(v))),
      },
    },
  })
})

it('keeps every event when several are saved at once', async () => {
  await Promise.all(['1', '2', '3', '4', '5'].map((id) => saveEvent(event(id))))
  expect((await getHistory()).map((e) => e.id)).toEqual(['5', '4', '3', '2', '1'])
})
it('replaces an event with the same id', async () => {
  await saveEvent(event('1'))
  await saveEvent({ ...event('1'), aiExplanation: 'updated' })
  expect(await getHistory()).toMatchObject([{ id: '1', aiExplanation: 'updated' }])
})
it('keeps the latest 100', async () => {
  for (let i = 0; i < 105; i++) await saveEvent(event(String(i)))
  const history = await getHistory()
  expect([history.length, history[0].id]).toEqual([100, '104'])
})
