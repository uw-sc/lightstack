-- #677 (SPEC-039): an RBAC policy's target_tenant is upstream's String(255), not a uuid: it holds a
-- project id or the wildcard '*' (neutron/db/rbac_db_models.py).
ALTER TABLE "rbac_policies" ALTER COLUMN "target_tenant" TYPE varchar(255);
