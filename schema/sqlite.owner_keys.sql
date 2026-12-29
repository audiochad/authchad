CREATE TABLE "auth_owner_api_keys" (
    "hash" BLOB NOT NULL,
    "id" BLOB NOT NULL,
    "owner" TEXT NOT NULL,
    "label" TEXT NOT NULL,
    "created_by" BLOB,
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
CREATE INDEX "auth_owner_api_keys_id" ON "auth_owner_api_keys" ("id");
CREATE INDEX "auth_owner_api_keys_owner" ON "auth_owner_api_keys" ("owner");
CREATE INDEX "auth_owner_api_keys_expires" ON "auth_owner_api_keys" ("expires");
INSERT INTO "auth_features" ("name", "level", "version") VALUES ('owner_keys', 1, 1);
