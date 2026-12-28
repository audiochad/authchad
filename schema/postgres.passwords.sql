CREATE TABLE "public"."auth_passwords" (
    "user" BYTEA NOT NULL,
    "scheme" TEXT NOT NULL,
    "hash" TEXT NOT NULL,
    "pepper" TEXT,
    "created" BIGINT NOT NULL,
    "changed" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("user")
);
CREATE INDEX "auth_passwords_scheme" ON "public"."auth_passwords" ("scheme");
INSERT INTO "public"."auth_features" ("name", "level", "version") VALUES ('passwords', 1, 1);
