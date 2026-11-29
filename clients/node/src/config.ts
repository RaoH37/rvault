/**
 * Client configuration, shared with the rvault command (spec/PROTOCOL.md,
 * section 6). Precedence: explicit options > environment (RVAULT_URL,
 * RVAULT_KEY, RVAULT_CA) > configuration file > defaults.
 */

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";

import { ConfigError } from "./errors.js";
import * as toml from "./toml.js";

/** Server URL used when none is configured. */
export const DEFAULT_URL = "http://localhost:12345";

const ENV_VARS = { url: "RVAULT_URL", key: "RVAULT_KEY", ca: "RVAULT_CA" } as const;
type Setting = keyof typeof ENV_VARS;

/** Environment variables, e.g. process.env. */
export type Env = Readonly<Record<string, string | undefined>>;

/** Server URL, private key file and extra CA bundle (PEM). */
export interface Config {
  url: string;
  key?: string;
  ca?: string;
}

/** Returns $XDG_CONFIG_HOME/rvault/client.toml (default ~/.config/rvault/client.toml). */
export function defaultPath(env: Env = process.env): string {
  const base = env.XDG_CONFIG_HOME ?? "";
  return join(isAbsolute(base) ? base : join(homedir(), ".config"), "rvault", "client.toml");
}

/**
 * Loads the configuration. Without path, the default file is read if it
 * exists; an explicit path must exist.
 */
export function load(path?: string, env: Env = process.env): Config {
  const values = readFile(path ?? defaultPath(env), path !== undefined);
  for (const [name, variable] of Object.entries(ENV_VARS) as [Setting, string][]) {
    const value = env[variable];
    if (value !== undefined && value !== "") {
      values.set(name, value);
    }
  }
  const url = values.get("url");
  const config: Config = { url: url === undefined || url === "" ? DEFAULT_URL : url };
  const key = expandHome(values.get("key"));
  const ca = expandHome(values.get("ca"));
  if (key !== undefined) {
    config.key = key;
  }
  if (ca !== undefined) {
    config.ca = ca;
  }
  return config;
}

/** Replaces a leading "~/" with the home directory; "" gives undefined. */
export function expandHome(path: string | undefined): string | undefined {
  if (path === undefined || path === "") {
    return undefined;
  }
  return path.startsWith("~/") ? join(homedir(), path.slice(2)) : path;
}

function readFile(path: string, required: boolean): Map<string, string> {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT" && !required) {
      return new Map();
    }
    throw new ConfigError(`read client config ${path}: ${(e as Error).message}`, { cause: e });
  }
  const values = toml.parse(text, path);
  for (const name of values.keys()) {
    if (!(name in ENV_VARS)) {
      throw new ConfigError(`client config ${path}: unknown key "${name}"`);
    }
  }
  return values;
}
