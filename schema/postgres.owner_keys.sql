CREATE TABLE "public"."auth_owner_api_keys" (
    "hash" BYTEA NOT NULL,
    "id" BYTEA NOT NULL,
    "owner" TEXT NOT NULL,
    "label" TEXT NOT NULL,
    "created_by" BYTEA,
    "name" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created" BIGINT NOT NULL,
    "expires" BIGINT NOT NULL,
    "last_used" BIGINT,
    "last_ip" TEXT,
    "replaced" BIGINT,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("hash")
);
CREATE INDEX "auth_owner_api_keys_id" ON "public"."auth_owner_api_keys" ("id");
CREATE INDEX "auth_owner_api_keys_owner" ON "public"."auth_owner_api_keys" ("owner");
CREATE INDEX "auth_owner_api_keys_expires" ON "public"."auth_owner_api_keys" ("expires");
INSERT INTO "public"."auth_features" ("name", "level", "version") VALUES ('owner_keys', 1, 1);
