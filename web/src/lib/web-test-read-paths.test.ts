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
  // From this file's URL and dirname, not the working directory or a parent
  // literal: the script refuses every use of either that it cannot parse.
  const libDir = fileURLToPath(new URL('.', import.meta.url))
  const repoRoot = path.dirname(path.dirname(path.dirname(libDir)))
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

  // The fixtures spell the working directory call as C and the parent
  // directory literal as U, so the scanner does not see them in this file.
  const C = ['process', 'cwd'].join('.') + '()'
  const U = "'" + '.'.repeat(2) + "'"

  it('lists a one-line resolve with literal segments', () => {
    const r = scan(`const p = path.resolve(${C}, ${U}, 'docs', 'ui', 'a.md')\n`)
    expect(r.status).toBe(0)
    expect(r.paths).toEqual(['docs/ui/a.md'])
  })

  it('lists a one-line literal resolve with no space or a tab', () => {
    const r = scan(
      `const a = path.resolve(${C},${U},'docs','b.md')\n` +
        `const b = path.resolve(${C},\t${U},\t"docs",\t'c.md')\n`,
    )
    expect(r.status).toBe(0)
    expect(r.paths).toEqual(['docs/b.md', 'docs/c.md'])
  })

  it('accepts a read inside web/ without listing it', () => {
    const r = scan(
      `const a = path.resolve(${C}, 'src/a.ts')\n` +
        `const c = path.resolve(${C}, 'src/lib/a.test.ts')\n`,
    )
    expect(r.status).toBe(0)
    expect(r.paths).toEqual([])
  })

  // A read inside web/ given as one literal with / parts and no parent part.
  it('accepts a multi-part e2e literal inside web/ without listing it', () => {
    const r = scan(
      `const t = fs.readFileSync(path.resolve(${C}, 'e2e/real-server/gateway-vips.spec.ts'), 'utf8');\n` +
        `const u = path.resolve(${C}, "e2e/real-server/x.spec.ts")\n`,
    )
    expect(r.status).toBe(0)
    expect(r.stderr).toBe('')
    expect(r.paths).toEqual([])
  })

  // Issue #2683: Preflight refused #2163 (row/2052-ui-gateway-vip before
  // af443f497) on coverage-matrix-gateway-vip.test.ts lines 50, 63, 123 and
  // 134: a variable path (`path.resolve(cwd, file)` in a loop), a `...p`
  // spread and a parent-literal Makefile read through that spread wrapper.
  // Those stay refused
  // (the variable and spread cases below): no static scan can name the file.
  // The form the tests can write instead, the inside-web path as several
  // literal arguments, was refused too; it is a read inside web/.
  it('accepts several literal arguments inside web/ without listing them', () => {
    const r = scan(
      `const t = fs.readFileSync(path.resolve(${C}, 'e2e', 'real-server', 'gateway-vips.spec.ts'), 'utf8');\n` +
        `const u = path.resolve(${C}, "e2e", 'real-server', 'x.spec.ts')\n`,
    )
    expect(r.status).toBe(0)
    expect(r.stderr).toBe('')
    expect(r.paths).toEqual([])
  })

  const badInsideParts: [string, string][] = [
    ['an empty part', `''`],
    ['a dot part', `'.'`],
    ['a leading slash', `'/real-server'`],
    ['a doubled slash', `'real-server//x'`],
    ['a trailing slash', `'real-server/'`],
    ['a backslash', `'real-server\\\\x'`],
  ]
  for (const [what, seg] of badInsideParts) {
    it(`fails closed on several inside-web literals with ${what}`, () => {
      const r = scan(`const p = path.resolve(${C}, 'e2e', ${seg}, 'x.spec.ts')\n`, 'refused.test.ts')
      expect(r.status).not.toBe(0)
      expect(r.stderr).toContain('refused.test.ts:1')
      expect(r.paths).toEqual([])
    })
  }

  const D = '.'.repeat(2)
  const refused: [string, string][] = [
    ['a resolve with the parent literal on the next line', `const p = path.resolve(${C},\n  ${U}, 'docs', 'a.md')\n`],
    ['no space before the parent literal in a join', `const p = path.join(${C},${U},'docs','a.md')\n`],
    ['a tab before the parent literal in a join', `const p = path.join(${C},\t${U}, 'docs', 'a.md')\n`],
    ['a variable segment in a resolve', `const p = path.resolve(${C}, ${U}, dir, 'a.md')\n`],
    ['a variable segment in a join', `const p = path.join(${C}, ${U}, dir)\n`],
    ['a template segment', `const p = path.resolve(${C}, ${U}, \`docs/\${name}\`)\n`],
    ['a bare repo-root resolve', `const root = path.resolve(${C}, ${U})\n`],
    ['another use of the working directory', `const root = path.dirname(${C})\n`],
    ['a parent literal held in a name', `const up = ${U}\n`],
    ['a parent path literal', `const f = ${U.slice(0, -1)}/docs/a.md'\n`],
    // A variable path cannot be confined to web/ by the scanner (review
    // round 4): tests read through webPath() instead.
    ['a variable path in a resolve', `const b = path.resolve(${C}, f)\n`],
    [
      'a variable assigned a literal with a parent part',
      `const f = 'src/${D}/${D}/docs/contract.md'\nconst s = fs.readFileSync(path.resolve(${C}, f), 'utf8')\n`,
    ],
    ['a parent part inside a literal', `const f = 'src/${D}/x'\n`],
    // Issue #2683: an inside-web literal followed by a parent literal.
    ['a parent literal after an inside-web literal', `const p = path.resolve(${C}, 'a', ${U}, 'b')\n`],
    // The other reads of the #2052 test that CI refused: a variable path, a
    // call split over lines and a spread stay refused (use webPath()).
    ['a variable file in a resolve', `expect(fs.existsSync(path.resolve(${C}, file)), file).toBe(true);\n`],
    ['a resolve split over lines', `const p = path.resolve(\n  ${C},\n  ${U},\n  'docs',\n)\n`],
    ['a spread in a resolve', `const read = (...p: string[]) => fs.readFileSync(path.resolve(${C}, ...p), 'utf8');\n`],
  ]
  for (const [what, source] of refused) {
    it(`fails closed on ${what}`, () => {
      const r = scan(source, 'refused.test.ts')
      expect(r.status).toBe(1)
      expect(r.stderr).toContain('refused.test.ts:')
    })
  }

  // Segments are joined, not resolved: a listed path must be exactly the
  // repo-relative path git reports, so a segment that is not canonical is
  // refused (main CI run 46355026591, review round 2).
  const nonCanonical: [string, string][] = [
    ['a ./ segment', "'./config'"],
    ['a . segment', "'.'"],
    ['a second parent segment', U],
    ['an empty segment', "''"],
    ['a leading /', "'/config'"],
    ['a trailing /', "'config/'"],
    ['a // inside', "'config//x'"],
    ['a /./ inside', "'config/./x'"],
    ['a parent part between parts', "'config/" + '.'.repeat(2) + "/x'"],
    ['a trailing /.', "'config/.'"],
    ['a backslash', "'config\\\\x'"],
  ]
  for (const [what, seg] of nonCanonical) {
    it(`fails closed on ${what} after the parent literal`, () => {
      const r = scan(`const p = path.resolve(${C}, ${U}, ${seg}, 'fixture.json')\n`, 'refused.test.ts')
      expect(r.status).toBe(1)
      expect(r.stderr).toContain('refused.test.ts:')
      expect(r.paths).toEqual([])
    })
  }

  // A read inside web/ is exempted, not listed: its literal must be canonical
  // too, or a .. part could resolve outside web/ and go unlisted (review
  // round 3).
  const escapesWeb: [string, string][] = [
    ['a parent part that leaves web/', `'src/${D}/${D}/docs/fixture.md'`],
    ['a . part then a parent part', `'src/./${D}/x'`],
    ['a parent part after web', `'web/${D}/pkg/x'`],
    ['a trailing parent part', `'a/${D}'`],
    ['a // inside', "'src//a.ts'"],
    ['a trailing /', "'src/a.ts/'"],
    ['a backslash', "'src\\\\a.ts'"],
    ['an absolute path', "'/etc/x'"],
  ]
  for (const [what, lit] of escapesWeb) {
    it(`fails closed on an inside-web literal with ${what}`, () => {
      const r = scan(`const p = path.resolve(${C}, ${lit})\n`, 'refused.test.ts')
      expect(r.status).toBe(1)
      expect(r.stderr).toContain('refused.test.ts:')
      expect(r.paths).toEqual([])
    })
  }

  it('lists a canonical multi-part segment as the joined path', () => {
    const r = scan(`const p = path.resolve(${C}, ${U}, 'docs/ui', 'coverage-matrix.md')\n`)
    expect(r.status).toBe(0)
    expect(r.paths).toEqual(['docs/ui/coverage-matrix.md'])
  })
})
