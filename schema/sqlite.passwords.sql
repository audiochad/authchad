CREATE TABLE "auth_passwords" (
    "user" BLOB NOT NULL,
    "scheme" TEXT NOT NULL,
    "hash" TEXT NOT NULL,
    "pepper" TEXT,
    "created" INTEGER NOT NULL,
    "changed" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("user")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_passwords_scheme" ON "auth_passwords" ("scheme");
INSERT INTO "auth_features" ("name", "level", "version") VALUES ('passwords', 1, 1);
