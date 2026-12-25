package keystone

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// SPEC-039 R1, contracts/tokens.md: a token carries the role chain admin → manager → member →
// reader — its assigned roles plus every role they imply — in every body Lightstack renders and in
// the JWT claims. Role assignments and their listings stay as assigned.

const (
	impliedProjectID   = "deadbeef-0000-4000-8000-000000039001"
	impliedMemberID    = "deadbeef-0000-4000-8000-000000039002"
	impliedOperatorID  = "deadbeef-0000-4000-8000-000000039003"
	impliedOperatorRID = "deadbeef-0000-4000-8000-000000039004"
	impliedPassword    = "implied-roles-secret"
	impliedAccess      = "AKIMPLIEDROLES0001"
	impliedSecret      = "implied-roles-ec2-secret"
)

// seedImpliedRoles installs a project, a user assigned only member on it (with an EC2 credential),
// and a user assigned only the operator-defined heat_stack_owner. Removed again on cleanup.
func seedImpliedRoles(t *testing.T) {
	t.Helper()
	seedRGWCompatFixtures(t) // resets the seeded admin to password "secret"
	ctx := context.Background()
	hash, err := bcrypt.GenerateFromPassword([]byte(impliedPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(ec2Blob{Access: impliedAccess, Secret: impliedSecret, UserID: impliedMemberID, TenantID: impliedProjectID})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO projects (id, name, description, enabled, domain_id) VALUES ($1, 'spec039-implied', '', true, $2)`,
			[]any{impliedProjectID, defaultDomainID}},
		{`INSERT INTO users (id, name, password_hash, enabled, domain_id) VALUES ($1, 'spec039-member', $2, true, $3)`,
			[]any{impliedMemberID, string(hash), defaultDomainID}},
		{`INSERT INTO users (id, name, password_hash, enabled, domain_id) VALUES ($1, 'spec039-operator', $2, true, $3)`,
			[]any{impliedOperatorID, string(hash), defaultDomainID}},
		{`INSERT INTO roles (id, name) VALUES ($1, 'heat_stack_owner')`, []any{impliedOperatorRID}},
		{`INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)`,
			[]any{impliedMemberID, impliedProjectID, rgwCompatMemberRoleID}},
		{`INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)`,
			[]any{impliedOperatorID, impliedProjectID, impliedOperatorRID}},
		{`INSERT INTO credentials (user_id, project_id, type, blob, access_key) VALUES ($1, $2, 'ec2', $3, $4)`,
			[]any{impliedMemberID, impliedProjectID, string(blob), impliedAccess}},
	} {
		if _, err := testPool.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("seed %q: %v", s.sql, err)
		}
	}
	t.Cleanup(func() {
		for _, s := range []string{
			`DELETE FROM credentials WHERE user_id = $1 OR user_id = $2`,
			`DELETE FROM role_assignments WHERE user_id = $1 OR user_id = $2`,
			`DELETE FROM users WHERE id = $1 OR id = $2`,
		} {
			if _, err := testPool.Exec(ctx, s, impliedMemberID, impliedOperatorID); err != nil {
				t.Errorf("cleanup %q: %v", s, err)
			}
		}
		if _, err := testPool.Exec(ctx, `DELETE FROM roles WHERE id = $1`, impliedOperatorRID); err != nil {
			t.Errorf("cleanup role: %v", err)
		}
		if _, err := testPool.Exec(ctx, `DELETE FROM projects WHERE id = $1`, impliedProjectID); err != nil {
			t.Errorf("cleanup project: %v", err)
		}
	})
}

// userPasswordBody is a project-scoped password request for a user named in the Default domain.
func userPasswordBody(name, password, projectID string) string {
	return fmt.Sprintf(`{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":%q,"domain":{"name":"Default"},"password":%q}}},"scope":{"project":{"id":%q}}}}`,
		name, password, projectID)
}

// roleNames reads token.roles from a token body. Where a body renders an id it is the name
// (contracts/tokens.md); the s3/ec2 bodies render the name alone.
func roleNames(t *testing.T, body []byte) []string {
	t.Helper()
	var b struct {
		Token struct {
			Roles []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"roles"`
		} `json:"token"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		t.Fatalf("decode token body: %v (%s)", err, body)
	}
	names := make([]string, 0, len(b.Token.Roles))
	for _, r := range b.Token.Roles {
		if r.ID != "" && r.ID != r.Name {
			t.Errorf("role %+v: id and name differ", r)
		}
		names = append(names, r.Name)
	}
	return names
}

func assertRoles(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: roles = %v; want %v", what, got, want)
	}
}

func TestTokenRolesCarryTheChain(t *testing.T) {
	requireDB(t)
	seedImpliedRoles(t)
	r := newTokenRouter(testRelease, newTokenAuthService())
	memberRoles := []string{"member", "reader"}

	t.Run("member, password", func(t *testing.T) {
		w := postTokens(t, r, userPasswordBody("spec039-member", impliedPassword, impliedProjectID))
		if w.Code != http.StatusCreated {
			t.Fatalf("issue: code=%d body=%s", w.Code, w.Body.String())
		}
		tok := w.Header().Get("X-Subject-Token")
		assertRoles(t, "password body", roleNames(t, w.Body.Bytes()), memberRoles)
		assertRoles(t, "password JWT", claimsOf(t, tok).Roles, memberRoles)

		w = postTokens(t, r, tokenAuthBody(tok, impliedProjectID))
		if w.Code != http.StatusCreated {
			t.Fatalf("token method: code=%d body=%s", w.Code, w.Body.String())
		}
		assertRoles(t, "token-method body", roleNames(t, w.Body.Bytes()), memberRoles)
		assertRoles(t, "token-method JWT", claimsOf(t, w.Header().Get("X-Subject-Token")).Roles, memberRoles)

		req := httptest.NewRequest(http.MethodGet, "/v3/auth/tokens", nil)
		req.Header.Set("X-Auth-Token", tok)
		req.Header.Set("X-Subject-Token", tok)
		// The stub auth stands in for the X-Auth-Token: the member validates its own token.
		req.Header.Set("X-Test-User", claimsOf(t, tok).UserID)
		req.Header.Set("X-Test-Roles", strings.Join(memberRoles, ","))
		vw := httptest.NewRecorder()
		r.ServeHTTP(vw, req)
		if vw.Code != http.StatusOK {
			t.Fatalf("validate: code=%d body=%s", vw.Code, vw.Body.String())
		}
		assertRoles(t, "GET /v3/auth/tokens", roleNames(t, vw.Body.Bytes()), memberRoles)
	})

	t.Run("admin", func(t *testing.T) {
		w := postTokens(t, r, passwordAuthBody("00000000-0000-0000-0000-000000000002"))
		if w.Code != http.StatusCreated {
			t.Fatalf("issue: code=%d body=%s", w.Code, w.Body.String())
		}
		want := []string{"admin", "manager", "member", "reader"}
		assertRoles(t, "admin body", roleNames(t, w.Body.Bytes()), want)
		assertRoles(t, "admin JWT", claimsOf(t, w.Header().Get("X-Subject-Token")).Roles, want)
	})

	t.Run("operator-defined role alone", func(t *testing.T) {
		w := postTokens(t, r, userPasswordBody("spec039-operator", impliedPassword, impliedProjectID))
		if w.Code != http.StatusCreated {
			t.Fatalf("issue: code=%d body=%s", w.Code, w.Body.String())
		}
		assertRoles(t, "operator body", roleNames(t, w.Body.Bytes()), []string{"heat_stack_owner"})
	})

	t.Run("s3tokens and ec2tokens", func(t *testing.T) {
		for _, path := range []string{"/v3/s3tokens", "/v3/ec2tokens"} {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(signedS3TokensBody(impliedAccess, impliedSecret)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Test-Roles", common.RoleService) // RGW's own token (identity:s3tokens_validate)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("%s: code=%d body=%s", path, w.Code, w.Body.String())
			}
			assertRoles(t, path, roleNames(t, w.Body.Bytes()), memberRoles)
		}
	})

	t.Run("assignment listings stay as assigned", func(t *testing.T) {
		for _, path := range []string{
			"/v3/role_assignments?user.id=" + impliedMemberID,
			"/v3/projects/" + impliedProjectID + "/users/" + impliedMemberID + "/roles",
		} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("X-Test-Roles", "admin,manager,member,reader")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("%s: code=%d body=%s", path, w.Code, w.Body.String())
			}
			body := w.Body.String()
			if !strings.Contains(body, `"member"`) && !strings.Contains(body, rgwCompatMemberRoleID) {
				t.Errorf("%s: member assignment missing: %s", path, body)
			}
			if strings.Contains(body, `"reader"`) || strings.Contains(body, "00000000-0000-0000-0000-000000000005") {
				t.Errorf("%s lists the implied reader role; assignments stay as assigned: %s", path, body)
			}
		}
	})
}
