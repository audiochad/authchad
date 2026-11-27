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
INSERT INTO "public"."auth_features" ("name", "level", "version") VALUES ('tenants', 1, 1);
