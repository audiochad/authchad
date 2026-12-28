CREATE TABLE "auth_totp" (
    "user" BLOB NOT NULL,
    "secret" BLOB NOT NULL,
    "nonce" BLOB NOT NULL,
    "key" TEXT NOT NULL,
    "last_step" INTEGER,
    "confirmed" INTEGER,
    "created" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("user")
) STRICT, WITHOUT ROWID;
INSERT INTO "auth_features" ("name", "level", "version") VALUES ('totp', 1, 1);
