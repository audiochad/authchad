export {
  AuthClient,
  actionFor,
  apiKeyAction,
  consentAction,
  createClient,
  deviceConsentAction,
  linkWarning,
  proofHeaders,
  type ActionProof,
  type Binding,
  type ClientConfig,
  type CodeSent,
  type DeviceRow,
  type EmailProof,
  type ExternalRow,
  type Json,
  type Me,
  type PasskeyRow,
  type PasswordProof,
  type ProviderProof,
  type ProviderPurpose,
  type Session,
  type SessionBody,
  type SessionMethod,
  type SessionRow,
  type SignedUp,
  type SignupAsk,
  type LinkLogin,
  type LinkWarning,
  type WaitingDevice,
  type WaitingLogin,
} from "./client.js";
export { AuthError, CLIENT_CODES, SERVER_CODES, isAuthError, type ClientCode, type ErrorCode, type ServerCode } from "./errors.js";
export { b64, unb64 } from "./encoding.js";
export { DEVICE_KEY_LENGTH, type DeviceSuite, deviceFingerprint } from "./fingerprint.js";
export {
  browserPasskeys,
  type Assertion,
  type Created,
  type CreationOptions,
  type NewCredential,
  type Passkeys,
  type RequestOptions,
  type Used,
} from "./passkeys.js";
export { parseRecoveryKey, recoveryKeyText } from "./recovery.js";
export { indexedDbStore, memoryStore, type KeyValueStore } from "./store.js";
