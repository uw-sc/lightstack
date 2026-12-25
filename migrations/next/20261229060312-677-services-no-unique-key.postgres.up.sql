-- #677 (SPEC-039): a service needs only its type, as upstream's service_create, and upstream's service
-- table has no unique key (catalog/backends/sql.py), so two services of one type may both be nameless.
ALTER TABLE "services" DROP CONSTRAINT "services_type_name_key";
