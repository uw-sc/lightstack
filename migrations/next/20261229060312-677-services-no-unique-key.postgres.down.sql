-- #677: the unique key on (type, name) back. Refused while two services share a type and a name.
ALTER TABLE "services" ADD CONSTRAINT "services_type_name_key" UNIQUE (type, name);
