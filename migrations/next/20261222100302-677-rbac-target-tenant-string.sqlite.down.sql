-- #677: target_tenant back to the baseline's TEXT without a length CHECK. Every value the up allowed
-- fits it, so nothing is refused.
CREATE TABLE "rbac_policies_rebuilt" (
    "id" TEXT NOT NULL DEFAULT (gen_random_uuid()),
    "project_id" TEXT NOT NULL,
    "object_type" TEXT NOT NULL CHECK (length("object_type") <= 50),
    "object_id" TEXT NOT NULL,
    "target_tenant" TEXT NOT NULL,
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
