/** Credentials returned by the server. */

import { inspect } from "node:util";

/** A credential. content is the secret: undefined in the result of Client.list, never shown by inspection. */
export class Credential {
  readonly id: number;
  readonly name: string;
  readonly description: string;
  readonly format: string;
  readonly content: string | undefined;
  readonly createdAt: Date;
  readonly updatedAt: Date;

  constructor(fields: {
    id: number;
    name: string;
    description: string;
    format: string;
    content?: string | undefined;
    createdAt: Date;
    updatedAt: Date;
  }) {
    this.id = fields.id;
    this.name = fields.name;
    this.description = fields.description;
    this.format = fields.format;
    this.content = fields.content;
    this.createdAt = fields.createdAt;
    this.updatedAt = fields.updatedAt;
  }

  /** Builds a credential from the JSON object of the API. */
  static fromAPI(data: unknown): Credential {
    if (typeof data !== "object" || data === null) {
      throw new TypeError("invalid credential in the response");
    }
    const d = data as Record<string, unknown>;
    return new Credential({
      id: Number(d.id),
      name: String(d.name),
      description: typeof d.description === "string" ? d.description : "",
      format: String(d.format),
      content: typeof d.credentials === "string" ? d.credentials : undefined,
      createdAt: new Date(String(d.created_at)),
      updatedAt: new Date(String(d.updated_at)),
    });
  }

  /** console.log and util.inspect never show the secret. */
  [inspect.custom](): string {
    const secret = this.content === undefined ? "undefined" : "[REDACTED]";
    return `Credential { id: ${String(this.id)}, name: ${JSON.stringify(this.name)}, format: ${JSON.stringify(this.format)}, content: ${secret} }`;
  }

  toString(): string {
    return this[inspect.custom]();
  }
}
