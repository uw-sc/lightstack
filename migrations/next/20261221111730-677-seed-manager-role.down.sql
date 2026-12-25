-- #677: remove the seeded manager role; an operator's own manager row stays.
DELETE FROM roles WHERE id = '00000000-0000-0000-0000-000000000006';
