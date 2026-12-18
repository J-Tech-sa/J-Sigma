// SPDX-License-Identifier: Apache-2.0
/**
 * Leading PCRE/Sigma inline flag extraction (`(?i)`, `(?m)`, `(?s)`, `(?x)`), extended-mode
 * comment/whitespace stripping, and `\A`/`\z` JavaScript regex normalization.
 */

/**
 * Extracts cumulative leading inline regex flags (`(?imsx-imsx)`) from `rawPattern`,
 * returning the stripped body, sorted active JS flags (`i`/`m`/`s`), and extended-mode status.
 */
export function extractLeadingInlineFlags(rawPattern: string): {
  readonly body: string;
  readonly flags: string;
  readonly hasExtendedMode: boolean;
  readonly sawExtendedFlag: boolean;
} {
  let pattern = rawPattern;
  const flagSet = new Set<string>();
  let sawExtendedFlag = false;

  while (true) {
    const m = /^\(\?([imsx-]+)\)/.exec(pattern);
    if (!m) break;
    const spec = m[1] ?? '';
    let negate = false;
    for (const ch of spec) {
      if (ch === '-') {
        negate = true;
      } else if (ch === 'i' || ch === 'm' || ch === 's' || ch === 'x') {
        if (ch === 'x') {
          sawExtendedFlag = true;
        }
        if (negate) flagSet.delete(ch);
        else flagSet.add(ch);
      }
    }
    pattern = pattern.slice(m[0].length);
  }

  const hasExtendedMode = flagSet.has('x');
  flagSet.delete('x');
  const flags = Array.from(flagSet).sort().join('');
  return { body: pattern, flags, hasExtendedMode, sawExtendedFlag };
}

/**
 * Strips leading `(?x)` / `(?-x)` inline flag tokens and, when extended mode (`x`) is active,
 * removes unescaped whitespace and `# ... \n` comments outside `[...]` character classes
 * (preserving escaped `\ ` / `\#` and literal leading `]` / `^]` inside character classes).
 * Patterns without any leading `x` / `-x` inline flag are returned verbatim.
 */
export function normalizeExtendedRegexPattern(rawPattern: string): string {
  const { body, flags, hasExtendedMode, sawExtendedFlag } = extractLeadingInlineFlags(rawPattern);
  if (!sawExtendedFlag) {
    return rawPattern;
  }

  let normalizedBody = body;
  if (hasExtendedMode) {
    let stripped = '';
    let inClass = false;
    let justEnteredClass = false;
    let canBeLeadingRightBracket = false;
    for (let i = 0; i < body.length; i += 1) {
      const ch = body[i]!;
      if (inClass) {
        if (ch === '\\' && i + 1 < body.length) {
          stripped += ch + body[i + 1]!;
          i += 1;
          justEnteredClass = false;
          canBeLeadingRightBracket = false;
          continue;
        }
        if (ch === '^' && justEnteredClass) {
          stripped += ch;
          justEnteredClass = false;
          canBeLeadingRightBracket = true;
          continue;
        }
        if (ch === ']' && canBeLeadingRightBracket) {
          stripped += ch;
          justEnteredClass = false;
          canBeLeadingRightBracket = false;
          continue;
        }
        if (
          ch === '[' &&
          i + 1 < body.length &&
          (body[i + 1] === ':' || body[i + 1] === '=' || body[i + 1] === '.')
        ) {
          const posixKind = body[i + 1]!;
          const closeIdx = body.indexOf(`${posixKind}]`, i + 2);
          if (closeIdx !== -1) {
            stripped += body.slice(i, closeIdx + 2);
            i = closeIdx + 1;
            justEnteredClass = false;
            canBeLeadingRightBracket = false;
            continue;
          }
        }
        if (ch === ']') {
          inClass = false;
        }
        justEnteredClass = false;
        canBeLeadingRightBracket = false;
        stripped += ch;
        continue;
      }

      if (ch === '\\' && i + 1 < body.length) {
        stripped += ch + body[i + 1]!;
        i += 1;
        continue;
      }
      if (ch === '[') {
        inClass = true;
        justEnteredClass = true;
        canBeLeadingRightBracket = true;
        stripped += ch;
        continue;
      }
      if (/\s/.test(ch)) continue;
      if (ch === '#') {
        while (i < body.length && body[i] !== '\n') i += 1;
        continue;
      }
      stripped += ch;
    }
    normalizedBody = stripped;
  }

  return flags ? `(?${flags})${normalizedBody}` : normalizedBody;
}

/**
 * Normalizes Sigma/PCRE inline flags (`(?i)`/`(?m)`/`(?s)`/`(?x)`) and string-boundary anchors
 * (`\A` -> `^`, `\z` -> `$` outside character classes) into a JavaScript `RegExp` body and flag string.
 */
export function normalizeJsRegexPattern(rawPattern: string): {
  readonly normalizedJs: string;
  readonly flags: string;
} {
  const extendedNormalized = normalizeExtendedRegexPattern(rawPattern);
  const { body: jsPattern, flags } = extractLeadingInlineFlags(extendedNormalized);

  let normalizedJs = '';
  let inClass = false;
  for (let i = 0; i < jsPattern.length; i += 1) {
    const ch = jsPattern[i]!;
    if (ch === '\\' && i + 1 < jsPattern.length) {
      const next = jsPattern[i + 1]!;
      if (!inClass && next === 'A') {
        normalizedJs += '^';
        i += 1;
        continue;
      }
      if (!inClass && next === 'z') {
        normalizedJs += '$';
        i += 1;
        continue;
      }
      normalizedJs += ch + next;
      i += 1;
      continue;
    }
    if (ch === '[' && !inClass) inClass = true;
    else if (ch === ']' && inClass) inClass = false;
    normalizedJs += ch;
  }

  return { normalizedJs, flags };
}
