CREATE TABLE "auth_places" (
    "owner" BLOB NOT NULL,
    "place" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "generation" INTEGER NOT NULL,
    "created" INTEGER NOT NULL,
    "version" INTEGER NOT NULL,
    PRIMARY KEY ("owner")
) STRICT, WITHOUT ROWID;
CREATE INDEX "auth_places_state" ON "auth_places" ("state");
INSERT INTO "auth_features" ("name", "level", "version") VALUES ('places', 1, 1);
