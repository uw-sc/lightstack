package nova

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// TestMigrationReads: the migration lists render a migration's flavours, a ?project_id that is no id
// lists nothing, and a server's migration addressed by an id that is no migration's — malformed or
// unknown — is 404 on every per-migration route, on both backends.
func TestMigrationReads(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	rel, err := apiversion.Select(apiversion.Names()[0])
	if err != nil {
		t.Fatal(err)
	}
	_, engine := novaPolicyEngine(t, rel)
	admin := novaHeaders(polP, "admin")

	t.Run("flavours", func(t *testing.T) {
		seedNovaPolicyFixtures(t)
		execSubRuleFixture(t, "UPDATE server_migrations SET old_flavor_id = $1, new_flavor_id = $2 WHERE id = $3", polFlavor, polFlavor2, polMig)
		for _, path := range []string{"/v2.1/os-migrations?project_id=" + polP, "/v2.1/servers/" + polServer + "/migrations"} {
			code, body := doReq(engine, http.MethodGet, path, "", admin)
			wantStatus(t, path, code, body, http.StatusOK)
			m := seededMigration(t, path, body)
			if m != nil && (m["old_instance_type_id"] != polFlavor || m["new_instance_type_id"] != polFlavor2) {
				t.Errorf("%s: old_instance_type_id %v, new_instance_type_id %v; want %s, %s",
					path, m["old_instance_type_id"], m["new_instance_type_id"], polFlavor, polFlavor2)
			}
		}
	})

	// Every column but the ids is nullable: a row holding NULLs is listed and shown, its values null,
	// never skipped from a list nor a 500 on show.
	t.Run("NULL columns", func(t *testing.T) {
		seedNovaPolicyFixtures(t)
		execSubRuleFixture(t, `UPDATE server_migrations SET source_node = NULL, dest_node = NULL, status = NULL,
			migration_type = NULL, created_at = NULL, updated_at = NULL WHERE id = $1`, polMig)
		for _, path := range []string{"/v2.1/os-migrations?project_id=" + polP, "/v2.1/servers/" + polServer + "/migrations"} {
			code, body := doReq(engine, http.MethodGet, path, "", admin)
			wantStatus(t, path, code, body, http.StatusOK)
			if m := seededMigration(t, path, body); m != nil {
				assertNullMigration(t, path, m)
			}
		}
		path := "/v2.1/servers/" + polServer + "/migrations/" + polMig
		code, body := doReq(engine, http.MethodGet, path, "", admin)
		wantStatus(t, path, code, body, http.StatusOK)
		var show struct {
			Migration map[string]any `json:"migration"`
		}
		if err := json.Unmarshal([]byte(body), &show); err != nil {
			t.Fatalf("%s: %v in %s", path, err, body)
		}
		assertNullMigration(t, path, show.Migration)
	})

	t.Run("project_id that is no id", func(t *testing.T) {
		seedNovaPolicyFixtures(t)
		code, body := doReq(engine, http.MethodGet, "/v2.1/os-migrations?project_id=not-a-uuid", "", admin)
		wantStatus(t, "GET /v2.1/os-migrations?project_id=not-a-uuid", code, body, http.StatusOK)
		if body != `{"migrations":[]}` {
			t.Errorf("GET /v2.1/os-migrations?project_id=not-a-uuid: %s; want no migrations", body)
		}
	})

	for _, id := range []string{"not-a-uuid", "03900000-0000-4000-8000-0000000002ff"} {
		base := "/v2.1/servers/" + polServer + "/migrations/" + id
		for _, tc := range []struct{ method, path, body string }{
			{http.MethodGet, base, ""},
			{http.MethodDelete, base, ""},
			{http.MethodPost, base + "/action", `{"force_complete": null}`},
		} {
			seedNovaPolicyFixtures(t)
			what := tc.method + " " + tc.path
			code, body := doReq(engine, tc.method, tc.path, tc.body, admin)
			assertNovaFault(t, what, code, body, http.StatusNotFound, "itemNotFound", "migration could not be found.")
		}
	}
}

// assertNullMigration fails unless m, a migration whose nullable columns are all NULL, renders each of
// them as a present null.
func assertNullMigration(t *testing.T, what string, m map[string]any) {
	t.Helper()
	for _, k := range []string{"source_node", "dest_node", "status", "migration_type", "created_at", "updated_at"} {
		if v, present := m[k]; !present || v != nil {
			t.Errorf("%s: %s = %v (present %v); want present and null", what, k, v, present)
		}
	}
}
