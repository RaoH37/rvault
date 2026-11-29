/**
 * Reads the subset of TOML used by client.toml: comments, blank lines and
 * "key = string" lines (basic or literal strings). Anything else is refused
 * rather than misread.
 */

import { ConfigError } from "./errors.js";

const LINE = /^([A-Za-z0-9_-]+)\s*=\s*(.*)$/;
const BASIC_STRING = /^"((?:[^"\\]|\\.)*)"(.*)$/s;
const ESCAPE = /\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)/gs;
// eslint-disable-next-line no-control-regex -- control characters are what this rejects
const CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f]/;
const ESCAPES: Readonly<Record<string, string>> = {
  b: "\b",
  t: "\t",
  n: "\n",
  f: "\f",
  r: "\r",
  '"': '"',
  "\\": "\\",
};

/** Parses text; where names the file in error messages. */
export function parse(text: string, where = "config"): Map<string, string> {
  const result = new Map<string, string>();
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) {
      return;
    }
    const at = `${where}:${String(index + 1)}`;
    const [key, value] = parseLine(line, at);
    if (result.has(key)) {
      throw new ConfigError(`${at}: duplicate key ${key}`);
    }
    result.set(key, value);
  });
  return result;
}

function parseLine(line: string, at: string): [string, string] {
  const m = LINE.exec(line);
  if (m?.[1] === undefined || m[2] === undefined) {
    throw new ConfigError(`${at}: unsupported TOML (expected key = "string")`);
  }
  const [value, rest] = parseString(m[2], at);
  const tail = rest.trim();
  if (tail !== "" && !tail.startsWith("#")) {
    throw new ConfigError(`${at}: unexpected text after the value`);
  }
  return [m[1], value];
}

function parseString(text: string, at: string): [string, string] {
  if (text.startsWith("'")) {
    const close = text.indexOf("'", 1);
    if (close < 0) {
      throw new ConfigError(`${at}: unterminated string`);
    }
    return [checkChars(text.slice(1, close), at), text.slice(close + 1)];
  }
  if (text.startsWith('"')) {
    const m = BASIC_STRING.exec(text);
    if (m?.[1] === undefined || m[2] === undefined) {
      throw new ConfigError(`${at}: unterminated string`);
    }
    return [
      checkChars(
        m[1].replace(ESCAPE, (_, seq: string) => unescape(seq, at)),
        at,
      ),
      m[2],
    ];
  }
  throw new ConfigError(`${at}: unsupported TOML value (expected a quoted string)`);
}

function unescape(seq: string, at: string): string {
  const simple = ESCAPES[seq];
  if (simple !== undefined) {
    return simple;
  }
  if (seq.length > 1) {
    const code = parseInt(seq.slice(1), 16);
    if (code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff)) {
      return String.fromCodePoint(code);
    }
  }
  throw new ConfigError(`${at}: invalid escape in string`);
}

function checkChars(value: string, at: string): string {
  if (CONTROL.test(value)) {
    throw new ConfigError(`${at}: control character in string`);
  }
  return value;
}
