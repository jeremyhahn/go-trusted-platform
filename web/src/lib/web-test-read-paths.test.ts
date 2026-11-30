// @vitest-environment node
import { execFileSync, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'

// CI derives, from the tests themselves, the files outside web/ that the Web
// Console unit tests read, so a pull request that changes one of them runs the
// Web Console job (main CI run 46355026591: a PR that changed
// docs/ui/coverage-matrix.md skipped that job and broke it on main).
describe('scripts/web-test-read-paths.sh', () => {
  // From this file's URL, not the working directory: the script refuses
  // every use of the working directory it cannot parse into literal segments.
  const repoRoot = fileURLToPath(new URL('../../../', import.meta.url))
  const script = path.join(repoRoot, 'scripts', 'web-test-read-paths.sh')

  function run(): string[] {
    const out = execFileSync('bash', [script], { encoding: 'utf8' })
    return out.split('\n').filter((l) => l !== '')
  }

  const tmpDirs: string[] = []
  afterEach(() => {
    for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true })
  })

  // Runs the script over a temporary tree holding one test file.
  function scan(source: string, name = 'fixture.test.ts') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'web-test-read-paths-'))
    tmpDirs.push(dir)
    fs.writeFileSync(path.join(dir, name), source)
    const r = spawnSync('bash', [script, dir], { encoding: 'utf8' })
    return {
      status: r.status,
      paths: r.stdout.split('\n').filter((l) => l !== ''),
      stderr: r.stderr,
    }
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

  // The fixtures name the working directory call through C, so the scanner
  // does not see it in this file's own source.
  const C = ['process', 'cwd()'].join('.')

  it('lists a one-line resolve with literal segments', () => {
    const r = scan(`const p = path.resolve(${C}, '..', 'docs', 'ui', 'a.md')\n`)
    expect(r.status).toBe(0)
    expect(r.paths).toEqual(['docs/ui/a.md'])
  })

  it('lists a one-line literal resolve with no space or a tab', () => {
    const r = scan(
      `const a = path.resolve(${C},'..','docs','b.md')\n` +
        `const b = path.resolve(${C},\t'..',\t"docs",\t'c.md')\n`,
    )
    expect(r.status).toBe(0)
    expect(r.paths).toEqual(['docs/b.md', 'docs/c.md'])
  })

  const refused: [string, string][] = [
    ['a resolve with .. on the next line', `const p = path.resolve(${C},\n  '..', 'docs', 'a.md')\n`],
    ["no space before '..' in a join", `const p = path.join(${C},'..','docs','a.md')\n`],
    ["a tab before '..' in a join", `const p = path.join(${C},\t'..', 'docs', 'a.md')\n`],
    ['a variable segment in a resolve', `const p = path.resolve(${C}, '..', dir, 'a.md')\n`],
    ['a variable segment in a join', `const p = path.join(${C}, '..', dir)\n`],
    ['a template segment', `const p = path.resolve(${C}, '..', \`docs/\${name}\`)\n`],
    ['a bare repo-root resolve', `const root = path.resolve(${C}, '..')\n`],
    ['another use of the working directory', `const root = path.dirname(${C})\n`],
  ]
  for (const [what, source] of refused) {
    it(`fails closed on ${what}`, () => {
      const r = scan(source, 'refused.test.ts')
      expect(r.status).toBe(1)
      expect(r.stderr).toContain('refused.test.ts:')
    })
  }
})
