package database

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SPEC-039 R2, data-model.md *Role*: the fragment 677-seed-manager-role seeds `manager` as
// …0006 beside the baseline's admin, member and reader, only when no role of that name exists, and
// its down removes …0006 alone.

const managerRoleID = "00000000-0000-0000-0000-000000000006"

// managerSeedFragment returns the SQL of the seed fragment's up or down file for the backend of url.
func managerSeedFragment(t *testing.T, url, direction string) string {
	t.Helper()
	backend, err := ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"*-677-seed-manager-role." + string(backend) + "." + direction + ".sql",
		"*-677-seed-manager-role." + direction + ".sql"} {
		matches, err := filepath.Glob(filepath.Join("../../migrations", fragmentDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) == 1 {
			sql, err := os.ReadFile(matches[0])
			if err != nil {
				t.Fatal(err)
			}
			return string(sql)
		}
	}
	t.Fatalf("no %s fragment 677-seed-manager-role in migrations/%s", direction, fragmentDir)
	return ""
}

// rolesOf lists the roles of the database at url as name → id.
func rolesOf(t *testing.T, ctx context.Context, url string) map[string]string {
	t.Helper()
	db, err := Open(ctx, url, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(ctx, "SELECT name, id FROM roles")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, id string
		if err := rows.Scan(&name, &id); err != nil {
			t.Fatal(err)
		}
		out[name] = strings.ToLower(id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestManagerRoleSeeded(t *testing.T) {
	ctx := context.Background()
	url, _ := freshDatabase(t, "lightstack_manager_seed")
	if err := MigrateUp(url, "../../migrations"); err != nil {
		t.Fatalf("up: %v", err)
	}
	want := map[string]string{
		"admin":   "00000000-0000-0000-0000-000000000003",
		"member":  "00000000-0000-0000-0000-000000000004",
		"reader":  "00000000-0000-0000-0000-000000000005",
		"manager": managerRoleID,
	}
	got := rolesOf(t, ctx, url)
	for name, id := range want {
		if got[name] != id {
			t.Errorf("role %s: id %q; want %q (roles %v)", name, got[name], id, got)
		}
	}

	if err := execMigrationSQL(ctx, url, managerSeedFragment(t, url, "down")); err != nil {
		t.Fatalf("fragment down: %v", err)
	}
	got = rolesOf(t, ctx, url)
	if _, ok := got["manager"]; ok {
		t.Errorf("after the fragment's down, manager remains: %v", got)
	}
	for _, name := range []string{"admin", "member", "reader"} {
		if got[name] != want[name] {
			t.Errorf("the fragment's down touched %s: %v", name, got)
		}
	}
}

// TestManagerRoleSeedKeepsAnOperatorsRow: a deployment whose operator created `manager` before the
// fragment keeps that row, gains no second one, and the fragment's down leaves it.
func TestManagerRoleSeedKeepsAnOperatorsRow(t *testing.T) {
	ctx := context.Background()
	url, _ := freshDatabase(t, "lightstack_manager_keep")
	migrateFolderNoChecks(t, url, withoutFragments(os.DirFS("../../migrations")), 0)
	const operators = "deadbeef-0000-4000-8000-000000039006"
	if err := execMigrationSQL(ctx, url,
		"INSERT INTO roles (id, name) VALUES ('"+operators+"', 'manager')"); err != nil {
		t.Fatalf("operator's manager row: %v", err)
	}
	if err := execMigrationSQL(ctx, url, managerSeedFragment(t, url, "up")); err != nil {
		t.Fatalf("fragment up over an existing manager: %v", err)
	}
	if got := rolesOf(t, ctx, url); got["manager"] != operators {
		t.Errorf("manager = %q; want the operator's %q (roles %v)", got["manager"], operators, got)
	}
	if err := execMigrationSQL(ctx, url, managerSeedFragment(t, url, "down")); err != nil {
		t.Fatalf("fragment down: %v", err)
	}
	if got := rolesOf(t, ctx, url); got["manager"] != operators {
		t.Errorf("the fragment's down removed the operator's manager row: %v", got)
	}
}
