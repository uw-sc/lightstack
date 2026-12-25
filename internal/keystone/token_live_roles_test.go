package keystone_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/keystone"
	"github.com/gin-gonic/gin"
)

// A token's roles are the user's current assignments, read at every validation, as upstream's token
// model computes them (models/token_model.py roles, _validate_project_scope): a removed assignment
// stops authorizing at once, a new one takes effect at once, and a token left with no role on its
// project is refused.

const (
	liveRolesMember = "00000000-0000-0000-0000-000000000004"
	liveRolesAdmin  = "00000000-0000-0000-0000-000000000003"
)

// tokenRoleNames is the role names GET /v3/auth/tokens renders for the token, validated with itself.
func tokenRoleNames(t *testing.T, identity *gin.Engine, token string) (int, []string) {
	t.Helper()
	code, body := e2eDo(identity, http.MethodGet, "/v3/auth/tokens", token, "", "X-Subject-Token", token)
	if code != http.StatusOK {
		return code, nil
	}
	var resp struct {
		Token struct {
			Roles []struct{ Name string } `json:"roles"`
		} `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	var names []string
	for _, r := range resp.Token.Roles {
		names = append(names, r.Name)
	}
	return code, names
}

func TestTokenRolesAreTheCurrentAssignments(t *testing.T) {
	pool := keystone.PoolForTests()
	if pool == nil {
		t.Skip("set LIGHTSTACK_TEST_DB_URL to run DB-backed keystone tests")
	}
	seedRoleChainE2E(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, entry := range apiversion.Names() {
		t.Run(entry, func(t *testing.T) {
			rel, err := apiversion.Select(entry)
			if err != nil {
				t.Fatal(err)
			}
			s := newE2EStack(t, rel)
			// The role-chain fixture's operator, given member as well: removing member leaves it the
			// operator role, so its token stays valid for a caller holding no persona.
			exec(`INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)`, e2eOperator, e2eProject, liveRolesMember)
			token := e2eToken(t, s.identity, "spec039-e2e-operator")
			image := `{"name": "spec039-live-roles", "disk_format": "raw", "container_format": "bare"}`

			if code, body := e2eDo(s.image, http.MethodPost, "/v2/images", token, image); code != http.StatusCreated {
				t.Fatalf("member: image create: %d %s; want 201", code, body)
			}

			// member removed: the same token no longer acts as a member, and its body lists no member.
			exec(`DELETE FROM role_assignments WHERE user_id = $1 AND project_id = $2 AND role_id = $3`, e2eOperator, e2eProject, liveRolesMember)
			if code, body := e2eDo(s.image, http.MethodPost, "/v2/images", token, image); code != http.StatusForbidden {
				t.Errorf("member removed: image create: %d %s; want 403", code, body)
			}
			code, names := tokenRoleNames(t, s.identity, token)
			if code != http.StatusOK || slices.Contains(names, "member") || slices.Contains(names, "reader") {
				t.Errorf("member removed: token roles = %d %v; want 200 without member or reader", code, names)
			}

			// admin assigned: the same token acts as an administrator at once.
			if code, body := e2eDo(s.identity, http.MethodGet, "/v3/roles", token, ""); code != http.StatusForbidden {
				t.Errorf("before admin: role list: %d %s; want 403", code, body)
			}
			exec(`INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)`, e2eOperator, e2eProject, liveRolesAdmin)
			if code, body := e2eDo(s.identity, http.MethodGet, "/v3/roles", token, ""); code != http.StatusOK {
				t.Errorf("admin assigned: role list: %d %s; want 200", code, body)
			}
			if code, names := tokenRoleNames(t, s.identity, token); code != http.StatusOK || !slices.Contains(names, "admin") || !slices.Contains(names, "member") {
				t.Errorf("admin assigned: token roles = %d %v; want 200 with admin and its implied member", code, names)
			}

			// Every role removed: the token has no access to its project, so it is refused, as upstream's
			// _validate_project_scope.
			exec(`DELETE FROM role_assignments WHERE user_id = $1 AND project_id = $2`, e2eOperator, e2eProject)
			if code, body := e2eDo(s.image, http.MethodGet, "/v2/images", token, ""); code != http.StatusUnauthorized {
				t.Errorf("no role left: image list: %d %s; want 401", code, body)
			}
			if code, _ := tokenRoleNames(t, s.identity, token); code != http.StatusUnauthorized {
				t.Errorf("no role left: validate the token with itself: %d; want 401", code)
			}
			exec(`INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)`, e2eOperator, e2eProject, e2eOpRole)
		})
	}
}
