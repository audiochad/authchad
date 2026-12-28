/** The refusal codes of the server (`rust/formats/core/src/error.rs`). An application's hooks can add their own. */
export const SERVER_CODES = [
  "invalid_request",
  "ceremony_invalid",
  "passkey_refused",
  "unauthenticated",
  "forbidden",
  "not_found",
  "step_up_required",
  "conflict",
  "taken",
  "signup_closed",
  "last_passkey",
  "last_sign_in",
  "passkey_required",
  "on_hold",
  "not_while_viewing",
  "view_ended",
  "invalid_dpop_proof",
  "use_dpop_nonce",
  "invalid_client",
  "invalid_grant",
  "invalid_scope",
  "invalid_target",
  "unsupported_grant_type",
  "authorization_pending",
  "slow_down",
  "access_denied",
  "expired_token",
  "external_identity_refused",
  "rate_limited",
  "wrong_code",
  "too_many_codes",
  "recovery_key_required",
  "unconfirmed",
  "domain_refused",
  "client_ip_missing",
  "not_ready",
  "moving",
  "wrong_credentials",
  "weak_password",
  "captcha_failed",
  "wrong_totp",
  "second_factor_required",
  "unavailable",
] as const;

/** The codes of this client, for failures that happen before or after the server answers. */
export const CLIENT_CODES = [
  /** The request did not reach the server, or its answer did not arrive. */
  "network",
  /** The server's answer has an unexpected shape. */
  "malformed",
  /** The person cancelled the passkey prompt, or its time ran out. */
  "cancelled",
  /** The authenticator already has a passkey for this account. */
  "already_registered",
  /** The browser refused the passkey prompt, for example for this address. */
  "passkey_failed",
  /** The passkey gave no PRF output, so it cannot unlock the identity key. */
  "no_prf",
  /** A key does not open, or a key is not valid. */
  "key",
  /** The typed recovery key has a wrong length, character or checksum. */
  "recovery_key_invalid",
  /** The server sent a device fingerprint that differs from the one of the device's keys. */
  "fingerprint_mismatch",
  /** `fetch` was asked to send the session to another origin than the server's. */
  "other_origin",
  /** The call needs end-to-end encryption, or a configuration value that is missing. */
  "unsupported",
] as const;

export type ServerCode = (typeof SERVER_CODES)[number];
export type ClientCode = (typeof CLIENT_CODES)[number];
export type ErrorCode = ServerCode | ClientCode;

/** Every failure of this package. `code` is stable: show your own text for it. */
export class AuthError extends Error {
  override readonly name = "AuthError";
  /** A code of the server, of this client, or of the application's hooks. */
  readonly code: ErrorCode | (string & {});
  /** The HTTP status, if the server refused. */
  readonly status: number | undefined;
  /** The server's text for a person, if its answer has one. Show it as plain text. */
  readonly serverMessage: string | undefined;

  constructor(code: ErrorCode | (string & {}), status?: number, serverMessage?: string) {
    super(code);
    this.code = code;
    this.status = status;
    this.serverMessage = serverMessage;
  }
}

/** Is `e` an {@link AuthError}, with this code if one is given? */
export function isAuthError(e: unknown, code?: ErrorCode | (string & {})): e is AuthError {
  return e instanceof AuthError && (code === undefined || e.code === code);
}

/** The refusal in a server's answer. */
export async function refusal(res: Response): Promise<AuthError> {
  const body = (await res.json().catch(() => null)) as { error?: unknown; message?: unknown } | null;
  // A route that is not there, such as one of a feature that is off, answers an empty 404.
  const bare = res.status === 404 ? "not_found" : res.status >= 500 ? "unavailable" : "malformed";
  const code = typeof body?.error === "string" ? body.error : bare;
  const message = typeof body?.message === "string" ? body.message : undefined;
  return new AuthError(code, res.status, message);
}
