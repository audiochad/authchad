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
INSERT INTO "auth_features" ("name", "level", "version") VALUES ('tenants', 1, 1);
