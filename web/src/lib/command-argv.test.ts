import { describe, expect, it } from 'vitest';

import { splitCommand } from './command-argv';

// #2045: ExecContainer takes an argv and does no shell parsing, so the page
// splits the typed command the way a POSIX shell would.

describe('splitCommand', () => {
  it('splits plain words', () => {
    expect(splitCommand('ls -la /srv')).toEqual(['ls', '-la', '/srv']);
  });

  it('collapses repeated and surrounding whitespace', () => {
    expect(splitCommand('  echo   hello \t world  ')).toEqual(['echo', 'hello', 'world']);
  });

  it('returns no arguments for blank input', () => {
    expect(splitCommand('   ')).toEqual([]);
  });

  it('keeps single-quoted text literal', () => {
    expect(splitCommand("sh -c 'echo \"$HOME\" \\n'")).toEqual(['sh', '-c', 'echo "$HOME" \\n']);
  });

  it('honours backslash escapes inside double quotes', () => {
    expect(splitCommand('echo "say \\"hi\\" \\\\ \\$x \\` \\n"')).toEqual(['echo', 'say "hi" \\ $x ` \\n']);
  });

  it('lets a backslash escape a space outside quotes', () => {
    expect(splitCommand('cat my\\ file.txt')).toEqual(['cat', 'my file.txt']);
  });

  it('joins adjacent quoted and unquoted parts into one argument', () => {
    expect(splitCommand(`a'b c'"d e"f`)).toEqual(['ab cd ef']);
  });

  it('keeps an empty quoted argument', () => {
    expect(splitCommand("printf '' x")).toEqual(['printf', '', 'x']);
    expect(splitCommand('printf "" x')).toEqual(['printf', '', 'x']);
  });

  it('throws on an unterminated single quote', () => {
    expect(() => splitCommand("echo 'oops")).toThrow('unterminated quote');
  });

  it('throws on an unterminated double quote', () => {
    expect(() => splitCommand('echo "oops')).toThrow('unterminated quote');
  });

  it('throws on a trailing backslash', () => {
    expect(() => splitCommand('rm target\\')).toThrow('unterminated escape');
    expect(() => splitCommand('\\')).toThrow('unterminated escape');
    expect(splitCommand('a\\ b')).toEqual(['a b']);
  });
});
