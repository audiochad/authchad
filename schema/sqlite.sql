CREATE TABLE "auth_meta" ("version" INTEGER NOT NULL);
INSERT INTO "auth_meta" VALUES (6);

CREATE TABLE "auth_users" (
    "id" BLOB NOT NULL,
    "identifier" TEXT,
    "created" INTEGER NOT NULL,
    "disabled" INTEGER NOT NULL,
    "hold_until" INTEGER,
    "recovered_at" INTEGER,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX "auth_users_identifier" ON "auth_users" ("identifier");

CREATE TABLE "auth_passkeys" (
    "id" BLOB NOT NULL,
    "user" BLOB NOT NULL,
    "public_key" BLOB NOT NULL,
    "sign_count" INTEGER NOT NULL,
    "backup_eligible" INTEGER NOT NULL,
    "aaguid" BLOB NOT NULL,
    "created" INTEGER NOT NULL,
    "last_used" INTEGER,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_passkeys_user" ON "auth_passkeys" ("user");

CREATE TABLE "auth_sessions" (
    "id" BLOB NOT NULL,
    "user" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "kind" TEXT NOT NULL,
    "jkt" BLOB,
    "credential" BLOB NOT NULL,
    "created" INTEGER NOT NULL,
    "renewed" INTEGER NOT NULL,
    "proved_at" INTEGER NOT NULL,
    "parent" BLOB,
    "actor" BLOB,
    "read_only" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_sessions_user" ON "auth_sessions" ("user");
CREATE INDEX "auth_sessions_credential" ON "auth_sessions" ("credential");
CREATE INDEX "auth_sessions_parent" ON "auth_sessions" ("parent");
CREATE INDEX "auth_sessions_expires" ON "auth_sessions" ("expires");

CREATE TABLE "auth_tokens" (
    "hash" BLOB NOT NULL,
    "kind" TEXT NOT NULL,
    "tenant" BLOB NOT NULL,
    "user" BLOB,
    "device" BLOB,
    "session" BLOB,
    "grant" BLOB,
    "jkt" BLOB,
    "used" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_tokens_user" ON "auth_tokens" ("user");
CREATE INDEX "auth_tokens_device" ON "auth_tokens" ("device");
CREATE INDEX "auth_tokens_session" ON "auth_tokens" ("session");
CREATE INDEX "auth_tokens_grant" ON "auth_tokens" ("grant");
CREATE INDEX "auth_tokens_expires" ON "auth_tokens" ("expires");

CREATE TABLE "auth_invites" (
    "hash" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "creator" BLOB,
    "identifier" TEXT,
    "data" TEXT NOT NULL,
    "created" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_invites_tenant" ON "auth_invites" ("tenant");
CREATE INDEX "auth_invites_expires" ON "auth_invites" ("expires");

CREATE TABLE "auth_api_keys" (
    "hash" BLOB NOT NULL,
    "id" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "user" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "last_used" INTEGER,
    "last_ip" TEXT,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX "auth_api_keys_id" ON "auth_api_keys" ("id");
CREATE INDEX "auth_api_keys_user" ON "auth_api_keys" ("user");
CREATE INDEX "auth_api_keys_expires" ON "auth_api_keys" ("expires");

CREATE TABLE "auth_used" (
    "hash" BLOB NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_used_expires" ON "auth_used" ("expires");

CREATE TABLE "auth_devices" (
    "id" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "kind" TEXT NOT NULL,
    "user" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "public_key" TEXT NOT NULL,
    "jkt" BLOB NOT NULL,
    "scope" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "created" INTEGER NOT NULL,
    "revoked" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_devices_user" ON "auth_devices" ("user");
CREATE INDEX "auth_devices_jkt" ON "auth_devices" ("jkt");

CREATE TABLE "auth_device_requests" (
    "hash" BLOB NOT NULL,
    "user_code" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "device" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "public_key" TEXT NOT NULL,
    "jkt" BLOB NOT NULL,
    "scope" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "ip" TEXT,
    "created" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "state" TEXT NOT NULL,
    "last_poll" INTEGER,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX "auth_device_requests_user_code" ON "auth_device_requests" ("user_code");
CREATE INDEX "auth_device_requests_expires" ON "auth_device_requests" ("expires");

CREATE TABLE "auth_identities" (
    "issuer" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "user" BLOB NOT NULL,
    "email" TEXT,
    "linked" INTEGER NOT NULL,
    "checked" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("issuer", "subject")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_identities_user" ON "auth_identities" ("user");

CREATE TABLE "auth_recovery_keys" (
    "user" BLOB NOT NULL,
    "verifier" BLOB NOT NULL,
    "created" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("user")
) STRICT, WITHOUT ROWID;

CREATE TABLE "auth_recoveries" (
    "hash" BLOB NOT NULL,
    "user" BLOB NOT NULL,
    "method" TEXT NOT NULL,
    "created" INTEGER NOT NULL,
    "ready_at" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_recoveries_user" ON "auth_recoveries" ("user");
CREATE INDEX "auth_recoveries_expires" ON "auth_recoveries" ("expires");

CREATE TABLE "auth_clients" (
    "id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "redirect_uris" TEXT NOT NULL,
    "jwks" TEXT,
    "created" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_clients_expires" ON "auth_clients" ("expires");

CREATE TABLE "auth_grants" (
    "id" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "user" BLOB NOT NULL,
    "client" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "audience" TEXT NOT NULL,
    "jkt" BLOB,
    "created" INTEGER NOT NULL,
    "last_used" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_grants_user" ON "auth_grants" ("user");
CREATE INDEX "auth_grants_client" ON "auth_grants" ("client");

CREATE TABLE "auth_codes" (
    "hash" BLOB NOT NULL,
    "kind" TEXT NOT NULL,
    "tenant" BLOB NOT NULL,
    "user" BLOB,
    "client" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "grant" BLOB,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_codes_user" ON "auth_codes" ("user");
CREATE INDEX "auth_codes_expires" ON "auth_codes" ("expires");

CREATE TABLE "auth_events" (
    "id" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "time" INTEGER NOT NULL,
    "user" BLOB,
    "device" BLOB,
    "action" TEXT NOT NULL,
    "target" TEXT,
    "ip" TEXT,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_events_user" ON "auth_events" ("user");
CREATE INDEX "auth_events_time" ON "auth_events" ("time");

CREATE TABLE "auth_outbox" (
    "id" BLOB NOT NULL,
    "kind" TEXT NOT NULL,
    "to" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "created" INTEGER NOT NULL,
    "attempts" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;

CREATE TABLE "auth_envelopes" (
    "user" BLOB NOT NULL,
    "kid" TEXT NOT NULL,
    "method" TEXT NOT NULL,
    "envelope" BLOB NOT NULL,
    "created" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("user", "kid")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_envelopes_user" ON "auth_envelopes" ("user");

CREATE TABLE "auth_tenants" (
    "id" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "created" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("id")
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX "auth_tenants_name" ON "auth_tenants" ("name");

CREATE TABLE "auth_memberships" (
    "tenant" BLOB NOT NULL,
    "user" BLOB NOT NULL,
    "state" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("tenant", "user")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_memberships_user" ON "auth_memberships" ("user");

CREATE TABLE "auth_places" (
    "owner" BLOB NOT NULL,
    "place" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "generation" INTEGER NOT NULL,
    "created" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("owner")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_places_state" ON "auth_places" ("state");

CREATE TABLE "auth_limits" (
    "hash" BLOB NOT NULL,
    "id" BLOB NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash", "id")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_limits_hash" ON "auth_limits" ("hash");
CREATE INDEX "auth_limits_expires" ON "auth_limits" ("expires");

CREATE TABLE "auth_leases" (
    "name" TEXT NOT NULL,
    "expires" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("name")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_leases_expires" ON "auth_leases" ("expires");
