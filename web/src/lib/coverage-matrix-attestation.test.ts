// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2038: AttestationService rows name their REST route and real-server spec.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const rows: Array<[string, string]> = [
  [
    'ListManifests',
    '| `AttestationService.ListManifests` | `GET /manifests` | `(dashboard)/attestation/eventlogs/page.tsx`<br>`(dashboard)/attestation/manifests/page.tsx`<br>`(dashboard)/attestation/page.tsx` (+2) | - | `tpm-attestation.spec.ts`<br>`real-server/attestation-manifest-reads.spec.ts` | covered |',
  ],
  [
    'GetDeviceReport',
    '| `AttestationService.GetDeviceReport` | `GET /reports/{device_id}` | `(dashboard)/devices/[id]/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/devices-port.spec.ts` | covered |',
  ],
  [
    'ListDeviceReports',
    '| `AttestationService.ListDeviceReports` | `GET /reports` | `(dashboard)/attestation/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts`<br>`real-server/devices-port.spec.ts` (+1) | covered |',
  ],
  [
    'RefreshDeviceReport',
    '| `AttestationService.RefreshDeviceReport` | `POST /reports/{device_id}/refresh` | `(dashboard)/devices/[id]/page.tsx`<br>`(dashboard)/devices/page.tsx` | - | `real-server/attest-cert-record.spec.ts`<br>`real-server/attestation-reports.spec.ts`<br>`real-server/dashboard.spec.ts` (+1) | covered |',
  ],
]

describe('coverage matrix: AttestationService', () => {
  it('names the REST route and spec of the manifest list and device report rows', () => {
    for (const [op, row] of rows) {
      expect(matrix.filter((line) => line === row), op).toHaveLength(1)
    }
  })

  it('keeps the AttestationService status summary', () => {
    expect(matrix.filter((line) => line === '| AttestationService | 16 | 15 | 0 | 0 | 1 | 0 |')).toHaveLength(1)
  })

  it('names files that exist', () => {
    const eventLogsPage = path.resolve(process.cwd(), 'src/app/(dashboard)/attestation/eventlogs/page.tsx')
    expect(fs.existsSync(eventLogsPage), 'src/app/(dashboard)/attestation/eventlogs/page.tsx').toBe(true)
    const manifestReadsSpec = path.resolve(process.cwd(), 'e2e/real-server/attestation-manifest-reads.spec.ts')
    expect(fs.existsSync(manifestReadsSpec), 'e2e/real-server/attestation-manifest-reads.spec.ts').toBe(true)
  })
})
