// @vitest-environment node
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

// CI derives, from the tests themselves, the files outside web/ that the Web
// Console unit tests read, so a pull request that changes one of them runs the
// Web Console job (main CI run 46355026591: a PR that changed
// docs/ui/coverage-matrix.md skipped that job and broke it on main).
describe('scripts/web-test-read-paths.sh', () => {
  // dirname, not a resolve of '..': the script refuses a bare repo-root
  // resolve, since it cannot tell which file a later join reads.
  const repoRoot = path.dirname(process.cwd())

  function run(): string[] {
    const out = execFileSync('bash', [path.join(repoRoot, 'scripts', 'web-test-read-paths.sh')], {
      cwd: process.cwd(),
      encoding: 'utf8',
    })
    return out.split('\n').filter((l) => l !== '')
  }

  it('lists the files outside web/ that the unit tests read', () => {
    const paths = run()
    expect(paths).toContain('docs/ui/coverage-matrix.md')
    expect(paths).toContain('pkg/webservice/v1/testdata/routes.golden')
    expect([...paths].sort()).toEqual(paths)
    expect(new Set(paths).size).toBe(paths.length)
  })

  it('lists only paths that exist under the repo root', () => {
    for (const p of run()) {
      expect(fs.existsSync(path.join(repoRoot, p)), p).toBe(true)
    }
  })
})
