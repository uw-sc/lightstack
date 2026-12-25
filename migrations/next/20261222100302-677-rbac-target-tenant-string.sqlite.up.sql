-- #677 (SPEC-039): target_tenant becomes upstream's String(255), as on PostgreSQL: TEXT with the length
-- CHECK the baseline renders VARCHAR(255) as. SQLite adds a CHECK by rebuilding the table; no table
-- references rbac_policies, so the rebuild runs in the migration's transaction with foreign keys on.
CREATE TABLE "rbac_policies_rebuilt" (
    "id" TEXT NOT NULL DEFAULT (gen_random_uuid()),
    "project_id" TEXT NOT NULL,
    "object_type" TEXT NOT NULL CHECK (length("object_type") <= 50),
    "object_id" TEXT NOT NULL,
    "target_tenant" TEXT NOT NULL CHECK (length("target_tenant") <= 255),
    "action" TEXT NOT NULL CHECK (length("action") <= 50),
    "created_at" TEXT DEFAULT (now()),
    "updated_at" TEXT DEFAULT (now()),
    PRIMARY KEY ("id")
) STRICT;
INSERT INTO "rbac_policies_rebuilt" SELECT * FROM "rbac_policies";
DROP TABLE "rbac_policies";
ALTER TABLE "rbac_policies_rebuilt" RENAME TO "rbac_policies";
CREATE INDEX "idx_rbac_policies_object" ON "rbac_policies" (object_type, object_id);
CREATE INDEX "idx_rbac_policies_project" ON "rbac_policies" (project_id);
CREATE INDEX "idx_rbac_policies_target" ON "rbac_policies" (target_tenant);
