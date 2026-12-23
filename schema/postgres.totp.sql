CREATE TABLE "public"."auth_totp" (
    "user" BYTEA NOT NULL,
    "secret" BYTEA NOT NULL,
    "nonce" BYTEA NOT NULL,
    "key" TEXT NOT NULL,
    "last_step" BIGINT,
    "confirmed" BIGINT,
    "created" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("user")
);
INSERT INTO "public"."auth_features" ("name", "level", "version") VALUES ('totp', 1, 1);
