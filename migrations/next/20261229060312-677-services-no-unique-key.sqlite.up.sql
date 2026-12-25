-- lightstack:foreign-keys-off
-- #677 (SPEC-039): a service needs only its type, as upstream's service_create, and upstream's service
-- table has no unique key (catalog/backends/sql.py), so two services of one type may both be nameless.
-- SQLite drops a table constraint by rebuilding the table; endpoints reference services, so this runs
-- with foreign keys off. The table is the baseline's without UNIQUE (type, name).
CREATE TABLE "services_rebuilt" (
    "id" TEXT NOT NULL DEFAULT (gen_random_uuid()),
    "type" TEXT NOT NULL CHECK (length("type") <= 255),
    "name" TEXT NOT NULL CHECK (length("name") <= 255),
    "description" TEXT,
    "enabled" INTEGER DEFAULT 1,
    "created_at" TEXT DEFAULT (now()),
    "updated_at" TEXT DEFAULT (now()),
    PRIMARY KEY ("id")
) STRICT;
INSERT INTO "services_rebuilt" SELECT * FROM "services";
DROP TABLE "services";
ALTER TABLE "services_rebuilt" RENAME TO "services";
