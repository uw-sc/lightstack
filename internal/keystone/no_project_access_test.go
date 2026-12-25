package keystone

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// TestNoProjectAccessIsUnauthorized: a scope whose user holds no role on its project is refused as
// upstream's _validate_project_scope refuses it, at issue and at validation alike (keystone/token/
// provider.py, models/token_model.py): Unauthorized, whose text keystone masks (SecurityError) to
// "The request you have made requires authentication." — with either method, and for a re-scope whose
// token lost its last role on its project.
func TestNoProjectAccessIsUnauthorized(t *testing.T) {
	requireIdentityDB(t)
	authSvc := newTokenAuthService()
	r := newTokenRouter(testRelease, authSvc)
	userID, name, password := seedPasswordUser(t, authSvc)
	t.Cleanup(func() {
		testPool.Exec(t.Context(), "DELETE FROM role_assignments WHERE user_id = $1", userID) //nolint:errcheck // best-effort cleanup
	})
	projectID := uuid.NewString()
	cleanupIdentityRow(t, "projects", projectID)
	mustExecIdentity(t, `INSERT INTO projects (id, name, description, enabled, domain_id) VALUES ($1, $2, '', true, $3)`,
		projectID, "no-access-"+projectID[:8], defaultDomainID)
	passwordBody := func(scope string) string {
		return fmt.Sprintf(`{"auth":{"identity":{"methods":["password"],"password":{"user":`+
			`{"name":%q,"domain":{"name":"Default"},"password":%q}}},"scope":%s}}`, name, password, scope)
	}
	projectScope := fmt.Sprintf(`{"project":{"id":%q}}`, projectID)
	assertRefused := func(label, body string) {
		t.Helper()
		w := postTokens(t, r, body)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"message":"`+authFailed+`"`) {
			t.Errorf("%s: %d %s; want 401 %q", label, w.Code, w.Body, authFailed)
		}
	}

	assertRefused("password, no role on the project", passwordBody(projectScope))
	unscoped, _ := issue(t, r, passwordBody(`"unscoped"`))
	assertRefused("token, no role on the project", tokenAuthBody(unscoped, projectID))

	mustExecIdentity(t, `INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)`,
		userID, projectID, rgwCompatMemberRoleID)
	scoped, _ := issue(t, r, passwordBody(projectScope))
	mustExecIdentity(t, `DELETE FROM role_assignments WHERE user_id = $1`, userID)
	assertRefused("re-scope of a token whose user lost the project's last role", tokenAuthBody(scoped, ""))
}
