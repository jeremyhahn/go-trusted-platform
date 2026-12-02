import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import { webPath } from './web-path'

// #2071: the vTPM template list, create, delete, detail and clone operations name the
// templates page and the real-server templates spec.

const matrix = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n')

const templatesPage = '`(dashboard)/devices/vtpm/templates/page.tsx`'
const templatesSpec = '`real-server/vtpm-templates.spec.ts`'

const templateRows: [string, string][] = [
  ['CreateTemplate', 'POST /templates'],
  ['DeleteTemplate', 'DELETE /templates/{id}'],
  ['ListTemplates', 'GET /templates'],
  ['GetTemplate', 'GET /templates/{id}'],
  ['CloneTemplate', 'POST /templates/{id}/clone'],
]

function rowFor(op: string, route: string, page: string, spec: string): string {
  return `| \`VTPMService.${op}\` | \`${route}\` | ${page} | - | ${spec} | covered |`
}

describe('coverage matrix: VTPMService templates', () => {
  it('lists the templates page operations as covered by the real-server templates spec', () => {
    for (const [op, route] of templateRows) {
      expect(matrix.filter((line) => line === rowFor(op, route, templatesPage, templatesSpec)), op).toHaveLength(1)
    }
  })

  it('names files that exist', () => {
    for (const file of [
      'src/app/(dashboard)/devices/vtpm/templates/page.tsx',
      'e2e/real-server/vtpm-templates.spec.ts',
    ]) {
      expect(fs.existsSync(webPath(file)), file).toBe(true)
    }
  })
})
