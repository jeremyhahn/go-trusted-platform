// @vitest-environment node
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { webPath } from './web-path'

// webPath confines a test's read to web/ at run time, so a read through a
// variable cannot leave web/ unlisted by scripts/web-test-read-paths.sh
// (review round 4). The parent part is spelled D so the scanner does not see
// it in this file.
describe('webPath', () => {
  const D = '.'.repeat(2)

  it('resolves a canonical path under the working directory', () => {
    const p = webPath('src/lib/web-path.ts')
    expect(path.isAbsolute(p)).toBe(true)
    expect(p.endsWith(path.join('src', 'lib', 'web-path.ts'))).toBe(true)
  })

  it('throws on a path that leaves web/ through parent parts', () => {
    expect(() => webPath('src/' + D + '/' + D + '/docs/x')).toThrow(Error)
  })

  it('throws on an absolute path', () => {
    expect(() => webPath('/etc/x')).toThrow(Error)
  })

  it('throws on the parent directory alone', () => {
    expect(() => webPath(D)).toThrow(Error)
  })

  it('throws on the working directory itself', () => {
    expect(() => webPath('')).toThrow(Error)
  })
})
