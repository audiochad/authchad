CREATE TABLE "public"."auth_meta" ("version" BIGINT NOT NULL);
INSERT INTO "public"."auth_meta" VALUES (6);

CREATE TABLE "public"."auth_users" (
    "id" BYTEA NOT NULL,
    "identifier" TEXT,
    "created" BIGINT NOT NULL,
    "disabled" BIGINT NOT NULL,
    "hold_until" BIGINT,
    "recovered_at" BIGINT,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "auth_users_identifier" ON "public"."auth_users" ("identifier");

CREATE TABLE "public"."auth_passkeys" (
    "id" BYTEA NOT NULL,
    "user" BYTEA NOT NULL,
    "public_key" BYTEA NOT NULL,
    "sign_count" BIGINT NOT NULL,
    "backup_eligible" BIGINT NOT NULL,
    "aaguid" BYTEA NOT NULL,
    "created" BIGINT NOT NULL,
    "last_used" BIGINT,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "auth_passkeys_user" ON "public"."auth_passkeys" ("user");

CREATE TABLE "public"."auth_sessions" (
    "id" BYTEA NOT NULL,
    "user" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "kind" TEXT NOT NULL,
    "jkt" BYTEA,
    "credential" BYTEA NOT NULL,
    "created" BIGINT NOT NULL,
    "renewed" BIGINT NOT NULL,
    "proved_at" BIGINT NOT NULL,
    "parent" BYTEA,
    "actor" BYTEA,
    "read_only" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "auth_sessions_user" ON "public"."auth_sessions" ("user");
CREATE INDEX "auth_sessions_credential" ON "public"."auth_sessions" ("credential");
CREATE INDEX "auth_sessions_parent" ON "public"."auth_sessions" ("parent");
CREATE INDEX "auth_sessions_expires" ON "public"."auth_sessions" ("expires");

CREATE TABLE "public"."auth_tokens" (
    "hash" BYTEA NOT NULL,
    "kind" TEXT NOT NULL,
    "tenant" BYTEA NOT NULL,
    "user" BYTEA,
    "device" BYTEA,
    "session" BYTEA,
    "grant" BYTEA,
    "jkt" BYTEA,
    "used" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE INDEX "auth_tokens_user" ON "public"."auth_tokens" ("user");
CREATE INDEX "auth_tokens_device" ON "public"."auth_tokens" ("device");
CREATE INDEX "auth_tokens_session" ON "public"."auth_tokens" ("session");
CREATE INDEX "auth_tokens_grant" ON "public"."auth_tokens" ("grant");
CREATE INDEX "auth_tokens_expires" ON "public"."auth_tokens" ("expires");

CREATE TABLE "public"."auth_invites" (
    "hash" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "creator" BYTEA,
    "identifier" TEXT,
    "data" TEXT NOT NULL,
    "created" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE INDEX "auth_invites_tenant" ON "public"."auth_invites" ("tenant");
CREATE INDEX "auth_invites_expires" ON "public"."auth_invites" ("expires");

CREATE TABLE "public"."auth_api_keys" (
    "hash" BYTEA NOT NULL,
    "id" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "user" BYTEA NOT NULL,
    "name" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "last_used" BIGINT,
    "last_ip" TEXT,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE UNIQUE INDEX "auth_api_keys_id" ON "public"."auth_api_keys" ("id");
CREATE INDEX "auth_api_keys_user" ON "public"."auth_api_keys" ("user");
CREATE INDEX "auth_api_keys_expires" ON "public"."auth_api_keys" ("expires");

CREATE TABLE "public"."auth_used" (
    "hash" BYTEA NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE INDEX "auth_used_expires" ON "public"."auth_used" ("expires");

CREATE TABLE "public"."auth_devices" (
    "id" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "kind" TEXT NOT NULL,
    "user" BYTEA NOT NULL,
    "name" TEXT NOT NULL,
    "public_key" TEXT NOT NULL,
    "jkt" BYTEA NOT NULL,
    "scope" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "created" BIGINT NOT NULL,
    "revoked" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "auth_devices_user" ON "public"."auth_devices" ("user");
CREATE INDEX "auth_devices_jkt" ON "public"."auth_devices" ("jkt");

CREATE TABLE "public"."auth_device_requests" (
    "hash" BYTEA NOT NULL,
    "user_code" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "device" BYTEA NOT NULL,
    "name" TEXT NOT NULL,
    "public_key" TEXT NOT NULL,
    "jkt" BYTEA NOT NULL,
    "scope" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "ip" TEXT,
    "created" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "state" TEXT NOT NULL,
    "last_poll" BIGINT,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE UNIQUE INDEX "auth_device_requests_user_code" ON "public"."auth_device_requests" ("user_code");
CREATE INDEX "auth_device_requests_expires" ON "public"."auth_device_requests" ("expires");

CREATE TABLE "public"."auth_identities" (
    "issuer" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "user" BYTEA NOT NULL,
    "email" TEXT,
    "linked" BIGINT NOT NULL,
    "checked" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("issuer", "subject")
);
CREATE INDEX "auth_identities_user" ON "public"."auth_identities" ("user");

CREATE TABLE "public"."auth_recovery_keys" (
    "user" BYTEA NOT NULL,
    "verifier" BYTEA NOT NULL,
    "created" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("user")
);

CREATE TABLE "public"."auth_recoveries" (
    "hash" BYTEA NOT NULL,
    "user" BYTEA NOT NULL,
    "method" TEXT NOT NULL,
    "created" BIGINT NOT NULL,
    "ready_at" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE INDEX "auth_recoveries_user" ON "public"."auth_recoveries" ("user");
CREATE INDEX "auth_recoveries_expires" ON "public"."auth_recoveries" ("expires");

CREATE TABLE "public"."auth_clients" (
    "id" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "redirect_uris" TEXT NOT NULL,
    "jwks" TEXT,
    "created" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "auth_clients_expires" ON "public"."auth_clients" ("expires");

CREATE TABLE "public"."auth_grants" (
    "id" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "user" BYTEA NOT NULL,
    "client" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "audience" TEXT NOT NULL,
    "jkt" BYTEA,
    "created" BIGINT NOT NULL,
    "last_used" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "auth_grants_user" ON "public"."auth_grants" ("user");
CREATE INDEX "auth_grants_client" ON "public"."auth_grants" ("client");

CREATE TABLE "public"."auth_codes" (
    "hash" BYTEA NOT NULL,
    "kind" TEXT NOT NULL,
    "tenant" BYTEA NOT NULL,
    "user" BYTEA,
    "client" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "grant" BYTEA,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE INDEX "auth_codes_user" ON "public"."auth_codes" ("user");
CREATE INDEX "auth_codes_expires" ON "public"."auth_codes" ("expires");

CREATE TABLE "public"."auth_events" (
    "id" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "time" BIGINT NOT NULL,
    "user" BYTEA,
    "device" BYTEA,
    "action" TEXT NOT NULL,
    "target" TEXT,
    "ip" TEXT,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE INDEX "auth_events_user" ON "public"."auth_events" ("user");
CREATE INDEX "auth_events_time" ON "public"."auth_events" ("time");

CREATE TABLE "public"."auth_outbox" (
    "id" BYTEA NOT NULL,
    "kind" TEXT NOT NULL,
    "to" TEXT NOT NULL,
    "data" TEXT NOT NULL,
    "created" BIGINT NOT NULL,
    "attempts" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);

CREATE TABLE "public"."auth_envelopes" (
    "user" BYTEA NOT NULL,
    "kid" TEXT NOT NULL,
    "method" TEXT NOT NULL,
    "envelope" BYTEA NOT NULL,
    "created" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("user", "kid")
);
CREATE INDEX "auth_envelopes_user" ON "public"."auth_envelopes" ("user");

CREATE TABLE "public"."auth_tenants" (
    "id" BYTEA NOT NULL,
    "name" TEXT NOT NULL,
    "created" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "auth_tenants_name" ON "public"."auth_tenants" ("name");

CREATE TABLE "public"."auth_memberships" (
    "tenant" BYTEA NOT NULL,
    "user" BYTEA NOT NULL,
    "state" TEXT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("tenant", "user")
);
CREATE INDEX "auth_memberships_user" ON "public"."auth_memberships" ("user");

CREATE TABLE "public"."auth_places" (
    "owner" BYTEA NOT NULL,
    "place" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "generation" BIGINT NOT NULL,
    "created" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("owner")
);
CREATE INDEX "auth_places_state" ON "public"."auth_places" ("state");

CREATE TABLE "public"."auth_limits" (
    "hash" BYTEA NOT NULL,
    "id" BYTEA NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash", "id")
);
CREATE INDEX "auth_limits_hash" ON "public"."auth_limits" ("hash");
CREATE INDEX "auth_limits_expires" ON "public"."auth_limits" ("expires");

CREATE TABLE "public"."auth_leases" (
    "name" TEXT NOT NULL,
    "expires" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("name")
);
CREATE INDEX "auth_leases_expires" ON "public"."auth_leases" ("expires");
