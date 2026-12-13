/// <reference types="vitest/globals" />
import fs from 'node:fs'
import path from 'node:path'
import { JSDOM } from 'jsdom'

function runBeacon(resources: Array<{ name: string; initiatorType: string }>, serverTimingDescription?: string) {
  const beaconJs = fs.readFileSync(path.resolve(process.cwd(), '../haproxy/page-protect-beacon.min.js'), 'utf8')
  const dom = new JSDOM('<html><head><script src="/_cx-assets.js?v=test"></script></head><body></body></html>', {
    url: 'https://example.com/page',
    runScripts: 'outside-only',
  })
  const win = dom.window as any
  win.performance.getEntriesByType = () => resources
  win.performance.getEntries = () => serverTimingDescription
    ? [{ serverTiming: [{ name: 'cxid', description: serverTimingDescription }] }]
    : []
  win.setTimeout = (fn: () => void) => {
    fn()
    return 1
  }
  win.Blob = class {
    text: string
    size: number
    constructor(parts: string[]) {
      this.text = parts.join('')
      this.size = this.text.length
    }
  }
  const calls: Array<{ url: string; body: { text: string; size: number } }> = []
  Object.defineProperty(win.navigator, 'sendBeacon', {
    value: (url: string, body: { text: string; size: number }) => {
      calls.push({ url, body })
      return true
    },
    configurable: true,
  })
  win.eval(beaconJs)
  return calls.map(call => ({ url: call.url, size: call.body.size, payload: JSON.parse(call.body.text) }))
}

describe('Page Protect beacon JavaScript', () => {
  it('splits large resource inventories into HAProxy-sized beacon posts', () => {
    const resources = Array.from({ length: 180 }, (_, i) => ({
      name: `https://cdn${i % 3}.example.com/assets/file-${i}-abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz.js`,
      initiatorType: 'script',
    }))

    const calls = runBeacon(resources)

    expect(calls.length).toBeGreaterThan(1)
    expect(Math.max(...calls.map(call => call.size))).toBeLessThanOrEqual(8192)
    const urls = calls.flatMap(call => call.payload.resources.map((r: any) => r.url))
    expect(new Set(urls).size).toBe(resources.length)
    expect(calls.every(call => call.url === '/_cx-assets')).toBe(true)
  })

  it('still posts an empty resource list when only beacon-trust cxid is present', () => {
    const calls = runBeacon([], 'test-cxid')

    expect(calls).toHaveLength(1)
    expect(calls[0].payload.cxid).toBe('test-cxid')
    expect(calls[0].payload.resources).toEqual([])
  })
})
