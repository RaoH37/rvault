/** API paths of credentials (spec/PROTOCOL.md, section 5). */

const UNRESERVED = /^[A-Za-z0-9\-._~]$/;

/**
 * Returns the request path of a credential designated by its id (all ASCII
 * digits) or its name; suffix is "" or "/raw".
 */
export function credentialPath(ref: string | number, suffix = ""): string {
  const s = String(ref);
  if (/^[0-9]+$/.test(s)) {
    return `/credentials/${s}${suffix}`;
  }
  return `/by-name/${escapeName(s)}${suffix}`;
}

/** Returns the path of the credential id, for updates and deletions. */
export function idPath(id: number): string {
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new TypeError(`invalid credential id ${String(id)}`);
  }
  return `/credentials/${String(id)}`;
}

/**
 * Percent-encodes every UTF-8 byte but the unreserved characters
 * (A-Z a-z 0-9 - . _ ~); "." and ".." entirely, since they would be read as
 * path segments.
 */
export function escapeName(name: string): string {
  if (name === "." || name === "..") {
    return name.replaceAll(".", "%2E");
  }
  let out = "";
  for (const byte of Buffer.from(name, "utf8")) {
    const c = String.fromCharCode(byte);
    out += UNRESERVED.test(c) ? c : `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}
