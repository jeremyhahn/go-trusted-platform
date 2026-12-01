import path from 'node:path'

// webPath resolves rel against the working directory (web/ when the unit
// tests run) and throws when the result is not strictly inside it. Tests that
// read a web/ file through a variable call it, because
// scripts/web-test-read-paths.sh cannot confine a variable path and refuses
// it: a read outside web/ must be a listed literal so CI runs the Web Console
// job when that file changes.
export function webPath(rel: string): string {
  const cwd = process.cwd()
  const result = path.resolve(cwd, rel)
  const r = path.relative(cwd, result)
  if (r === '' || r === '..' || r.startsWith('..' + path.sep) || path.isAbsolute(r)) {
    throw new Error(`webPath: ${JSON.stringify(rel)} does not resolve inside ${cwd}`)
  }
  return result
}
