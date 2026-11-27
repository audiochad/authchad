CREATE TABLE "public"."auth_places" (
    "owner" BYTEA NOT NULL,
    "place" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "generation" BIGINT NOT NULL,
    "created" BIGINT NOT NULL,
    "version" BIGINT NOT NULL,
    PRIMARY KEY ("owner")
);
CREATE INDEX "auth_places_state" ON "public"."auth_places" ("state");
INSERT INTO "public"."auth_features" ("name", "level", "version") VALUES ('places', 1, 1);
