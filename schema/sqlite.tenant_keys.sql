CREATE TABLE "auth_tenant_api_keys" (
    "hash" BLOB NOT NULL,
    "id" BLOB NOT NULL,
    "tenant" BLOB NOT NULL,
    "created_by" BLOB NOT NULL,
    "name" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created" INTEGER NOT NULL,
    "expires" INTEGER NOT NULL,
    "last_used" INTEGER,
    "last_ip" TEXT,
    "replaced" INTEGER,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("hash")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_tenant_api_keys_id" ON "auth_tenant_api_keys" ("id");
CREATE INDEX "auth_tenant_api_keys_tenant" ON "auth_tenant_api_keys" ("tenant");
CREATE INDEX "auth_tenant_api_keys_expires" ON "auth_tenant_api_keys" ("expires");
INSERT INTO "auth_features" ("name", "level", "version") VALUES ('tenant_keys', 2, 1);
