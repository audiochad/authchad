CREATE TABLE "public"."auth_tenant_api_keys" (
    "hash" BYTEA NOT NULL,
    "id" BYTEA NOT NULL,
    "tenant" BYTEA NOT NULL,
    "created_by" BYTEA NOT NULL,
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
CREATE INDEX "auth_tenant_api_keys_id" ON "public"."auth_tenant_api_keys" ("id");
CREATE INDEX "auth_tenant_api_keys_tenant" ON "public"."auth_tenant_api_keys" ("tenant");
CREATE INDEX "auth_tenant_api_keys_expires" ON "public"."auth_tenant_api_keys" ("expires");
INSERT INTO "public"."auth_features" ("name", "level", "version") VALUES ('tenant_keys', 2, 1);
