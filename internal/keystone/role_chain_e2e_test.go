package keystone_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/cinder"
	"github.com/cobaltcore-dev/lightstack/internal/glance"
	"github.com/cobaltcore-dev/lightstack/internal/keystone"
	"github.com/cobaltcore-dev/lightstack/internal/middleware"
	"github.com/cobaltcore-dev/lightstack/internal/neutron"
	"github.com/cobaltcore-dev/lightstack/internal/nova"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/cobaltcore-dev/lightstack/pkg/storage"
	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

// SPEC-039 US4, FR-007: the role chain end to end. A token is issued by Keystone, validated by the
// production auth middleware, and judged by each service's own rules: a user assigned only `manager`
// does what a member does in every service; a user assigned only an operator-defined role holds no
// persona, so it is refused every read that needs one — under both entries, except Block Storage
// under previous, whose deprecated defaults let any role on the project read (owner).

const (
	e2eProject  = "03920000-0000-4000-8000-000000000001"
	e2eManager  = "03920000-0000-4000-8000-000000000002"
	e2eOperator = "03920000-0000-4000-8000-000000000003"
	e2eOpRole   = "03920000-0000-4000-8000-000000000004"
	e2eSecret   = "role-chain-e2e-secret"
	e2ePassword = "role-chain-e2e-password"
)

// e2eStack is one entry's Identity and the four other services, each behind the production auth
// middleware as cmd/lightstack wires them.
type e2eStack struct {
	identity, compute, network, blockStorage, image *gin.Engine
}

func newE2EStack(t *testing.T, rel apiversion.Release) e2eStack {
	t.Helper()
	gin.SetMode(gin.TestMode)
	pool := keystone.PoolForTests()
	auth := keystone.NewAuthService(pool, e2eSecret, time.Hour)
	owner := reservation.NewOwner(pool, "role-chain-e2e")
	withAuth := func(register func(*gin.RouterGroup)) *gin.Engine {
		r := gin.New()
		r.Use(middleware.AuthMiddleware(auth))
		register(r.Group(""))
		return r
	}
	identity := gin.New()
	keystone.NewService(pool, rel, auth).RegisterRoutes(identity.Group(""), middleware.AuthMiddleware(auth), middleware.RequestBodyLimitMiddleware())
	image := gin.New()
	img, err := glance.NewService(pool, rel, storage.ImageStoreOptions{Mode: "stub"}, nil, owner)
	if err != nil {
		t.Fatal(err)
	}
	img.RegisterRoutes(image.Group(""), middleware.AuthMiddleware(auth))
	return e2eStack{
		identity:     identity,
		compute:      withAuth(nova.NewService(pool, rel, "", "stub", nil).RegisterRoutes),
		network:      withAuth(neutron.NewService(pool, rel, "stub", nil).RegisterRoutes),
		blockStorage: withAuth(cinder.NewService(pool, rel, "stub", "", "", owner).RegisterRoutes),
		image:        image,
	}
}

func seedRoleChainE2E(t *testing.T) {
	t.Helper()
	pool := keystone.PoolForTests()
	ctx := context.Background()
	hash, err := bcrypt.GenerateFromPassword([]byte(e2ePassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	const domain = "00000000-0000-0000-0000-000000000100"
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO projects (id, name, description, enabled, domain_id) VALUES ($1, 'spec039-e2e', '', true, $2)`, []any{e2eProject, domain}},
		{`INSERT INTO users (id, name, password_hash, enabled, domain_id) VALUES ($1, 'spec039-e2e-manager', $2, true, $3)`, []any{e2eManager, string(hash), domain}},
		{`INSERT INTO users (id, name, password_hash, enabled, domain_id) VALUES ($1, 'spec039-e2e-operator', $2, true, $3)`, []any{e2eOperator, string(hash), domain}},
		{`INSERT INTO roles (id, name) VALUES ($1, 'spec039-e2e-operator-role')`, []any{e2eOpRole}},
		{`INSERT INTO role_assignments (user_id, project_id, role_id) SELECT $1, $2, id FROM roles WHERE name = 'manager'`, []any{e2eManager, e2eProject}},
		{`INSERT INTO role_assignments (user_id, project_id, role_id) VALUES ($1, $2, $3)`, []any{e2eOperator, e2eProject, e2eOpRole}},
	} {
		if _, err := pool.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("seed %q: %v", s.sql, err)
		}
	}
	t.Cleanup(func() {
		for _, s := range []string{
			"DELETE FROM instances WHERE project_id = $1",
			"DELETE FROM volumes WHERE project_id = $1",
			"DELETE FROM networks WHERE project_id = $1",
			"DELETE FROM security_group_rules WHERE security_group_id IN (SELECT id FROM security_groups WHERE project_id = $1)",
			"DELETE FROM security_groups WHERE project_id = $1",
			"DELETE FROM images WHERE project_id = $1",
			"DELETE FROM role_assignments WHERE project_id = $1",
			"DELETE FROM users WHERE name LIKE 'spec039-e2e-%'",
			"DELETE FROM roles WHERE name = 'spec039-e2e-operator-role'",
			"DELETE FROM projects WHERE id = $1",
		} {
			args := []any{e2eProject}
			if !strings.Contains(s, "$1") {
				args = nil
			}
			if _, err := pool.Exec(ctx, s, args...); err != nil {
				t.Errorf("cleanup %q: %v", s, err)
			}
		}
	})
}

// e2eDo sends a request with a token and answers the status and body.
func e2eDo(r *gin.Engine, method, path, token, body string, headers ...string) (int, string) {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if token != "" {
		req.Header.Set("X-Auth-Token", token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// e2eToken issues a project-scoped password token for a user of e2eProject.
func e2eToken(t *testing.T, identity *gin.Engine, name string) string {
	t.Helper()
	body := fmt.Sprintf(`{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":%q,"domain":{"name":"Default"},"password":%q}}},"scope":{"project":{"id":%q}}}}`,
		name, e2ePassword, e2eProject)
	req := httptest.NewRequest(http.MethodPost, "/v3/auth/tokens", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	identity.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("issue a token for %s: %d %s", name, w.Code, w.Body.String())
	}
	return w.Header().Get("X-Subject-Token")
}

func idOf(t *testing.T, body string, keys ...string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("no %v in %s", keys, body)
		}
		v = m[k]
	}
	id, _ := v.(string)
	if id == "" {
		t.Fatalf("no %v in %s", keys, body)
	}
	return id
}

func TestRoleChainEndToEnd(t *testing.T) {
	if keystone.PoolForTests() == nil {
		t.Skip("set LIGHTSTACK_TEST_DB_URL to run DB-backed keystone tests")
	}
	seedRoleChainE2E(t)
	for _, entry := range apiversion.Names() {
		t.Run(entry, func(t *testing.T) {
			rel, err := apiversion.Select(entry)
			if err != nil {
				t.Fatal(err)
			}
			s := newE2EStack(t, rel)
			manager := e2eToken(t, s.identity, "spec039-e2e-manager")
			operator := e2eToken(t, s.identity, "spec039-e2e-operator")

			// manager → member → reader: the manager-only user creates in every service.
			code, body := e2eDo(s.image, http.MethodPost, "/v2/images", manager,
				`{"name": "spec039-e2e", "disk_format": "raw", "container_format": "bare", "visibility": "private"}`)
			if code != http.StatusCreated {
				t.Fatalf("manager: image create: %d %s; want 201", code, body)
			}
			imageID := idOf(t, body, "id")
			if code, body := e2eDo(s.image, http.MethodPut, "/v2/images/"+imageID+"/file", manager, "", "Content-Type", "application/octet-stream"); code != http.StatusNoContent {
				t.Fatalf("manager: image upload: %d %s; want 204", code, body)
			}
			if code, body := e2eDo(s.blockStorage, http.MethodPost, "/v3/volumes", manager, `{"volume": {"size": 1}}`); code != http.StatusAccepted {
				t.Errorf("manager: volume create: %d %s; want 202", code, body)
			}
			code, body = e2eDo(s.network, http.MethodPost, "/v2.0/networks", manager, `{"network": {"name": "spec039-e2e"}}`)
			if code != http.StatusCreated {
				t.Fatalf("manager: network create: %d %s; want 201", code, body)
			}
			networkID := idOf(t, body, "network", "id")
			if code, body := e2eDo(s.compute, http.MethodPost, "/v2.1/servers", manager,
				`{"server": {"name": "spec039-e2e", "flavorRef": "00000000-0000-0000-0000-000000000010", "imageRef": "`+imageID+`"}}`); code != http.StatusAccepted {
				t.Errorf("manager: server create: %d %s; want 202", code, body)
			}
			if code, body := e2eDo(s.identity, http.MethodGet, "/v3/roles/00000000-0000-0000-0000-000000000004", manager, ""); code != http.StatusOK {
				t.Errorf("manager: show the member role: %d %s; want 200 (manager on a managed role)", code, body)
			}

			// An operator-defined role alone holds no persona: every read that needs one is refused.
			refused := []struct {
				what     string
				engine   *gin.Engine
				path     string
				status   int
				contains string
			}{
				{"compute server list", s.compute, "/v2.1/servers", http.StatusForbidden, "os_compute_api:servers:index"},
				{"network show", s.network, "/v2.0/networks/" + networkID, http.StatusNotFound, "The resource could not be found."},
				{"image list", s.image, "/v2/images", http.StatusForbidden, "get_images"},
				{"identity role show", s.identity, "/v3/roles/00000000-0000-0000-0000-000000000004", http.StatusForbidden, "identity:get_role"},
			}
			for _, r := range refused {
				if code, body := e2eDo(r.engine, http.MethodGet, r.path, operator, ""); code != r.status || !strings.Contains(body, r.contains) {
					t.Errorf("operator role only: %s: %d %s; want %d containing %q", r.what, code, body, r.status, r.contains)
				}
			}
			code, body = e2eDo(s.blockStorage, http.MethodGet, "/v3/volumes", operator, "")
			switch entry {
			case apiversion.Actual:
				if code != http.StatusForbidden || !strings.Contains(body, "volume:get_all") {
					t.Errorf("operator role only, actual: volume list: %d %s; want 403 naming volume:get_all", code, body)
				}
			default:
				if code != http.StatusOK {
					t.Errorf("operator role only, previous: volume list: %d %s; want 200 (owner)", code, body)
				}
			}
		})
	}
}
