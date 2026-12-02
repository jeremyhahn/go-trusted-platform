// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2061: every ProxyService operation names its page and the real-server spec.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const routesPage = '`(dashboard)/networking/proxy/page.tsx`'
const routesSpec = '`real-server/proxy-routes.spec.ts`'

const routeRows: Array<[string, string]> = [
  ['CreateRoute', 'POST /routes'],
  ['GetRoute', 'GET /routes/{id}'],
  ['UpdateRoute', 'PUT /routes/{id}'],
  ['DeleteRoute', 'DELETE /routes/{id}'],
  ['ListRoutes', 'GET /routes'],
  ['GetProxyStatus', 'GET /status'],
  ['ReloadProxyConfig', 'POST /reload'],
]

const poolsPage = '`(dashboard)/networking/proxy/pools/page.tsx`'
const poolsSpec = '`real-server/proxy-pools.spec.ts`'

const poolRows: Array<[string, string]> = [
  ['CreatePool', 'POST /pools'],
  ['GetPool', 'GET /pools/{id}'],
  ['UpdatePool', 'PUT /pools/{id}'],
  ['DeletePool', 'DELETE /pools/{id}'],
  ['ListPools', 'GET /pools'],
  ['GetProxyConfig', 'GET /config'],
  ['GetZoneMatrix', 'GET /zone-matrix'],
]

function rowFor(op: string, route: string, page: string, spec: string): string {
  return `| \`ProxyService.${op}\` | \`${route}\` | ${page} | - | ${spec} | covered |`
}

describe('coverage matrix: ProxyService', () => {
  it('lists the routes page operations as covered by the real-server routes spec', () => {
    for (const [op, route] of routeRows) {
      expect(matrix.filter((line) => line === rowFor(op, route, routesPage, routesSpec)), op).toHaveLength(1)
    }
  })

  it('lists the pools page operations as covered by the real-server pools spec', () => {
    for (const [op, route] of poolRows) {
      expect(matrix.filter((line) => line === rowFor(op, route, poolsPage, poolsSpec)), op).toHaveLength(1)
    }
  })

  it('leaves no ProxyService operation partial or missing', () => {
    const open = matrix.filter(
      (line) =>
        line.startsWith('| `ProxyService.') && (line.endsWith('| partial |') || line.endsWith('| missing |')),
    )
    expect(open).toEqual([])
  })

  it('counts every ProxyService row as covered in the status summary', () => {
    expect(matrix.filter((line) => line === '| ProxyService | 14 | 14 | 0 | 0 | 0 | 0 |')).toHaveLength(1)
  })

  it('names files that exist', () => {
    const proxyPage = path.resolve(process.cwd(), 'src/app/(dashboard)/networking/proxy/page.tsx')
    expect(fs.existsSync(proxyPage), 'src/app/(dashboard)/networking/proxy/page.tsx').toBe(true)
    const proxyPoolsPage = path.resolve(process.cwd(), 'src/app/(dashboard)/networking/proxy/pools/page.tsx')
    expect(fs.existsSync(proxyPoolsPage), 'src/app/(dashboard)/networking/proxy/pools/page.tsx').toBe(true)
    const proxyRoutesSpec = path.resolve(process.cwd(), 'e2e/real-server/proxy-routes.spec.ts')
    expect(fs.existsSync(proxyRoutesSpec), 'e2e/real-server/proxy-routes.spec.ts').toBe(true)
    const proxyPoolsSpec = path.resolve(process.cwd(), 'e2e/real-server/proxy-pools.spec.ts')
    expect(fs.existsSync(proxyPoolsSpec), 'e2e/real-server/proxy-pools.spec.ts').toBe(true)
  })

  it('says the ProxyService slice has no operations left', () => {
    const slice = matrix.filter((line) => line.startsWith('24. **ProxyService'))
    expect(slice).toHaveLength(1)
    expect(slice[0]).toContain('0 operations left')
    expect(slice[0]).not.toContain('missing')
  })
})
