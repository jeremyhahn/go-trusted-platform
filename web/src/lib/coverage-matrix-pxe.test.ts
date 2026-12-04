// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2062: every PXEService operation names its page and the real-server spec.
// The real-server test daemon has no PXE section, so the spec runs the device
// flow only when the server offers PXE: those rows read gated-off (plan Q2).

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const page = '`(dashboard)/networking/pxe/page.tsx`'
const spec = '`real-server/pxe.spec.ts`'
const gatedOff = 'gated-off: no PXE section in the real-server test daemon'

const gatedRows: Array<[string, string]> = [
  ['GetDevice', 'GET /devices/{id}'],
  ['GetDeviceByMAC', 'GET /devices/mac/{mac}'],
  ['RemoveDevice', 'DELETE /devices/{id}'],
  ['UpdateState', 'PUT /devices/{id}/state'],
  ['SetDeviceEnrolled', 'POST /devices/{id}/enrolled'],
  ['Authorize', 'POST /devices/{id}/authorize'],
  ['Quarantine', 'POST /devices/{id}/quarantine'],
  ['Retry', 'POST /devices/{id}/retry'],
  ['GetEvents', 'GET /devices/{id}/events'],
  ['StartService', 'POST /start'],
  ['StopService', 'POST /stop'],
]

const coveredRows: Array<[string, string]> = [
  ['RegisterDevice', 'POST /devices'],
  ['ListDevices', 'GET /devices'],
  ['GetStatus', 'GET /status'],
]

describe('coverage matrix: PXEService', () => {
  it('lists the page operations as gated-off by the real-server PXE spec', () => {
    for (const [op, route] of gatedRows) {
      const row = `| \`PXEService.${op}\` | \`${route}\` | ${page} | - | ${spec} | ${gatedOff} |`
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('keeps register, list and status covered by the networking spec', () => {
    for (const [op, route] of coveredRows) {
      const row = `| \`PXEService.${op}\` | \`${route}\` | ${page} | - | \`networking.spec.ts\` | covered |`
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('lists the install webhook as not-UI', () => {
    const row =
      '| `PXEService.WebhookComplete` | `POST /webhook/complete` | - | - | - | not-UI: called by the booting machine |'
    expect(matrix.filter((line) => line === row)).toHaveLength(1)
  })

  it('leaves no PXEService operation partial or missing', () => {
    const open = matrix.filter(
      (line) => line.startsWith('| `PXEService.') && (line.endsWith('| partial |') || line.endsWith('| missing |')),
    )
    expect(open).toEqual([])
  })

  it('counts the gated-off rows as partial in the status summary', () => {
    expect(matrix.filter((line) => line === '| PXEService | 15 | 3 | 11 | 0 | 1 | 0 |')).toHaveLength(1)
    expect(
      matrix.filter((line) => line === '| **Total** | **530** | **300** | **56** | **89** | **54** | **31** |'),
    ).toHaveLength(1)
  })

  it('names files that exist', () => {
    expect(fs.existsSync(path.resolve(process.cwd(), 'src/app/(dashboard)/networking/pxe/page.tsx'))).toBe(true)
    expect(fs.existsSync(path.resolve(process.cwd(), 'src/components/features/pxe/pxe-device-dialog.tsx'))).toBe(true)
    expect(fs.existsSync(path.resolve(process.cwd(), 'e2e/real-server/pxe.spec.ts'))).toBe(true)
  })
})
