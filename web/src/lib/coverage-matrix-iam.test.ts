// @vitest-environment node
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// #2053: the PlatformIAMService (1/2) slice summary agrees with its rows.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const sliceOps = [
  'CreateGroup',
  'GetGroup',
  'UpdateGroup',
  'AddGroupMember',
  'RemoveGroupMember',
  'CheckPermission',
  'CreateToken',
  'RevokeToken',
  'VerifyToken',
  'CreateTenant',
  'GetTenant',
  'ListTenants',
  'UpdateTenant',
  'DeleteTenant',
]

function statusOf(op: string): string {
  const rows = matrix.filter((line) => line.startsWith(`| \`PlatformIAMService.${op}\` |`))
  expect(rows, op).toHaveLength(1)
  const cells = rows[0].split('|').map((c) => c.trim())
  return cells[cells.length - 2]
}

describe('coverage matrix: PlatformIAMService (1/2)', () => {
  const slice = matrix.filter((line) => line.startsWith('16. **PlatformIAMService (1/2)'))

  it('has one slice line', () => {
    expect(slice).toHaveLength(1)
  })

  it('counts the open rows the table lists as missing and partial', () => {
    const open = sliceOps.filter((op) => ['missing', 'partial'].includes(statusOf(op)))
    const missing = open.filter((op) => statusOf(op) === 'missing').length
    const partial = open.length - missing
    expect([missing, partial]).toEqual([5, 3])
    expect(slice[0]).toContain(`${open.length} operations (${missing} missing, ${partial} partial): ${open.join(', ')}.`)
  })

  it('lists the six reclassified operations apart from the open ones', () => {
    const reclassified = sliceOps.filter((op) => !['missing', 'partial'].includes(statusOf(op)))
    expect(reclassified).toHaveLength(6)
    const [open, apart] = slice[0].split('Reclassified by #2053 (6 operations):')
    expect(apart, 'the slice line names the reclassified operations').toBeDefined()
    for (const op of reclassified) {
      expect(open, op).not.toMatch(new RegExp(`\\b${op}\\b`))
      expect(apart, op).toMatch(new RegExp(`\\b${op}\\b`))
    }
  })
})
