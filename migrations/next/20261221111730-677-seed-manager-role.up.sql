-- #677: seed the manager role, upstream's persona between member and administrator, beside the
-- baseline's admin (…0003), member (…0004) and reader (…0005). Tokens carry the role chain
-- admin → manager → member → reader. A deployment whose operator created manager keeps that row.
INSERT INTO roles (id, name, created_at)
SELECT '00000000-0000-0000-0000-000000000006', 'manager', now()
WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = 'manager');
