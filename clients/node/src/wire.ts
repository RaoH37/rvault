/** SSH wire encoding (RFC 4251): uint32 big-endian and length-prefixed strings. */

/** Returns data as a length-prefixed SSH string. */
export function string(data: Uint8Array | string): Buffer {
  const raw = typeof data === "string" ? Buffer.from(data) : Buffer.from(data);
  return Buffer.concat([uint32(raw.length), raw]);
}

/** Returns value as a big-endian uint32. */
export function uint32(value: number): Buffer {
  const buf = Buffer.alloc(4);
  buf.writeUInt32BE(value);
  return buf;
}

/** Reads SSH wire data; throws a RangeError when it is truncated. */
export class Reader {
  #data: Buffer;
  #pos = 0;

  constructor(data: Uint8Array) {
    this.#data = Buffer.from(data);
  }

  /** Returns the next count bytes. */
  read(count: number): Buffer {
    if (count > this.#data.length - this.#pos) {
      throw new RangeError("truncated SSH data");
    }
    const chunk = this.#data.subarray(this.#pos, this.#pos + count);
    this.#pos += count;
    return chunk;
  }

  /** Returns the next uint32. */
  uint32(): number {
    return this.read(4).readUInt32BE();
  }

  /** Returns the next length-prefixed string. */
  string(): Buffer {
    return this.read(this.uint32());
  }
}
