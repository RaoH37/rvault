/** Errors thrown by the library: all extend RvaultError. */

const UNAUTHORIZED_HINT =
  "authentication failed (is the key registered, not revoked nor expired, and the clock on time?)";

/** Base class of the errors of this library; also network and TLS errors. */
export class RvaultError extends Error {
  override name = "RvaultError";
}

/** Invalid client configuration (URL, configuration file...). */
export class ConfigError extends RvaultError {
  override name = "ConfigError";
}

/** The signing key cannot be loaded. */
export class KeyLoadError extends RvaultError {
  override name = "KeyLoadError";
}

/** ssh-agent failed or refused to sign. */
export class AgentError extends RvaultError {
  override name = "AgentError";
}

/** A non-2xx response of the server. */
export class APIError extends RvaultError {
  override name = "APIError";
  /** The HTTP status. */
  readonly status: number;

  constructor(status: number, message?: string) {
    let text = message === undefined || message === "" ? `HTTP ${String(status)}` : message;
    if (status === 401) {
      text = UNAUTHORIZED_HINT;
    }
    super(`${String(status)}: ${text}`);
    this.status = status;
  }

  /** Returns the error matching an HTTP status. */
  static forStatus(status: number, message?: string): APIError {
    switch (status) {
      case 401:
        return new UnauthorizedError(status, message);
      case 403:
        return new ForbiddenError(status, message);
      case 404:
        return new NotFoundError(status, message);
      default:
        return new APIError(status, message);
    }
  }
}

/** 404: no credential with this id or name. */
export class NotFoundError extends APIError {
  override name = "NotFoundError";
}

/** 401: the signature was refused (the server logs the reason). */
export class UnauthorizedError extends APIError {
  override name = "UnauthorizedError";
}

/** 403: the key is read-only (or the Host header was refused). */
export class ForbiddenError extends APIError {
  override name = "ForbiddenError";
}
