-- lightstack:foreign-keys-off
-- #677: the unique key on (type, name) back, by the same rebuild. Refused while two services share a
-- type and a name.
CREATE TABLE "services_rebuilt" (
    "id" TEXT NOT NULL DEFAULT (gen_random_uuid()),
    "type" TEXT NOT NULL CHECK (length("type") <= 255),
    "name" TEXT NOT NULL CHECK (length("name") <= 255),
    "description" TEXT,
    "enabled" INTEGER DEFAULT 1,
    "created_at" TEXT DEFAULT (now()),
    "updated_at" TEXT DEFAULT (now()),
    PRIMARY KEY ("id"),
    UNIQUE (type, name)
) STRICT;
INSERT INTO "services_rebuilt" SELECT * FROM "services";
DROP TABLE "services";
ALTER TABLE "services_rebuilt" RENAME TO "services";
