package neutron

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/common/policytest"
	"github.com/cobaltcore-dev/lightstack/pkg/cache"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// TestGetNetworkCachedShowAuthorizes: a show served from the cache answers get_network as the uncached
// show does (SPEC-039 §1.3 404b) — the entry is keyed by project, not by role, so a caller of the
// project without reader meets an entry a member left and must still be hidden from it — and a cache hit
// lists the network's subnets as they are now, not as they were cached.
func TestGetNetworkCachedShowAuthorizes(t *testing.T) {
	requireDB(t)
	cacheInst, err := cache.NewCache(cache.Config{
		RedisURL: "redis://127.0.0.1:6379", Enabled: true,
		KeyPrefix: "spec039-cachedshow:", DefaultTTL: time.Minute,
	})
	if err != nil {
		t.Skipf("no local Redis for the cached show: %v", err)
	}
	t.Cleanup(func() { cacheInst.DeletePattern(context.Background(), "*") })

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(ErrorEnvelope())
	r.Use(func(c *gin.Context) {
		c.Set("project_id", c.GetHeader("X-Test-Project"))
		c.Set("roles", policytest.HeaderRoles(c))
	})
	NewService(testPool, testRelease, "stub", cacheInst).RegisterRoutes(&r.RouterGroup)

	project := createTestProject(t, "spec039-cachedshow")
	network := seedExternalNetwork(t, "spec039-cachedshow-"+uuid.NewString()[:6], project, false, false)
	member := map[string]string{"X-Test-Project": project, "X-Test-Roles": "member"}

	if code, body := doReq(r, http.MethodGet, "/v2.0/networks/"+network, member); code != http.StatusOK {
		t.Fatalf("first show: %d %s", code, body)
	}
	var cached gin.H
	if err := cacheInst.Get(context.Background(), networkCacheKey(project, network), &cached); err != nil {
		t.Fatalf("the show left no cache entry: %v", err)
	}

	subnet := seedSubnetOf(t, network, project, "10.39.250.0/24")
	code, body := doReq(r, http.MethodGet, "/v2.0/networks/"+network, member)
	var got struct {
		Network struct {
			Subnets []string `json:"subnets"`
		} `json:"network"`
	}
	if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil {
		t.Fatalf("cached show: %d %s", code, body)
	}
	if !slices.Equal(got.Network.Subnets, []string{subnet}) {
		t.Errorf("cached show lists subnets %v; want the one added since, %s", got.Network.Subnets, subnet)
	}

	noReader := map[string]string{"X-Test-Project": project, "X-Test-Roles": "heat_stack_owner"}
	code, body = doReq(r, http.MethodGet, "/v2.0/networks/"+network, noReader)
	var hidden map[string]any
	_ = json.Unmarshal([]byte(body), &hidden)
	want := map[string]any{"type": "HTTPNotFound", "message": npHidden, "detail": ""}
	if code != http.StatusNotFound || !reflect.DeepEqual(hidden, want) {
		t.Errorf("cached show to a caller without reader: %d %s; want 404 %v", code, body, want)
	}
}
