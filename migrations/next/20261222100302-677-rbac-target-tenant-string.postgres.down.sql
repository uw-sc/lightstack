-- #677: target_tenant back to uuid. Refused while a policy targets the wildcard '*' or anything else
-- that is not a uuid: the cast fails, naming the value.
ALTER TABLE "rbac_policies" ALTER COLUMN "target_tenant" TYPE uuid USING "target_tenant"::uuid;
