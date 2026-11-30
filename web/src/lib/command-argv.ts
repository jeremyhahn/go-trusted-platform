/**
 * splitCommand turns a typed command line into an argv the way a POSIX
 * shell would, without expansion: arguments split on unquoted whitespace,
 * single quotes keep their text literal, inside double quotes a backslash
 * escapes `"`, `\`, `$` and a backtick (and is kept before anything else),
 * outside quotes a backslash escapes any character, and an empty quoted
 * argument (`''` or `""`) is kept as an empty string. An open quote throws
 * `Error('unterminated quote')`; a backslash as the last character (where a
 * shell would wait for more input) throws `Error('unterminated escape')`, so
 * an incomplete command is never sent. ExecContainer runs the argv as given, with
 * no shell parsing of its own (#2045).
 */
export function splitCommand(text: string): string[] {
  const argv: string[] = [];
  let current = '';
  let inArg = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) throw new Error('unterminated quote');
      current += text.slice(i + 1, end);
      inArg = true;
      i = end + 1;
    } else if (ch === '"') {
      i++;
      let closed = false;
      while (i < text.length) {
        const c = text[i];
        if (c === '"') {
          closed = true;
          i++;
          break;
        }
        if (c === '\\' && i + 1 < text.length && '"\\$`'.includes(text[i + 1])) {
          current += text[i + 1];
          i += 2;
          continue;
        }
        current += c;
        i++;
      }
      if (!closed) throw new Error('unterminated quote');
      inArg = true;
    } else if (ch === '\\') {
      if (i + 1 >= text.length) throw new Error('unterminated escape');
      current += text[i + 1];
      inArg = true;
      i += 2;
    } else if (/\s/.test(ch)) {
      if (inArg) {
        argv.push(current);
        current = '';
        inArg = false;
      }
      i++;
    } else {
      current += ch;
      inArg = true;
      i++;
    }
  }
  if (inArg) argv.push(current);
  return argv;
}
