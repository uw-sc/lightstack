package keystone

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion/apiversiontest"
	"github.com/gin-gonic/gin"
)

// TestIdentityVersionDocument pins SPEC-036 FR-009 for Identity's /v3 document. The root document is
// pinned by cmd/lightstack's identity_root_test.go.
func TestIdentityVersionDocument(t *testing.T) {
	for label, rel := range apiversiontest.Entries(t) {
		t.Run(label, func(t *testing.T) {
			svc := NewService(nil, rel, NewAuthService(nil, "test", 0))
			r := apiversiontest.Engine(map[string]gin.HandlerFunc{"/v3": svc.GetVersion})
			apiversiontest.AssertDocument(t, label+" GET /v3", apiversiontest.Get(r, "/v3", nil).Body.Bytes(),
				apiversiontest.IdentityV3(rel.Identity.Version))
		})
	}
}

// TestIdentitySelfLinksFollowTheListener: Identity's self links name the port its listener serves on,
// whatever keystone.port configures, not the default 35357 — the root document's and /v3's alike
// (the root's was built from keystone.port before SPEC-039 moved it here).
func TestIdentitySelfLinksFollowTheListener(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	NewService(nil, testRelease, NewAuthService(nil, "test", 0)).RegisterRoutes(&r.RouterGroup, func(c *gin.Context) { c.Next() }, passBody)
	srv := httptest.NewServer(r)
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if port == "35357" {
		t.Skip("the test listener got the default port")
	}
	want := "http://identity.example:" + port + "/v3"
	for path, href := range map[string]func(body []byte) string{
		"/": func(body []byte) string {
			var doc struct {
				Versions struct {
					Values []struct{ Links []struct{ Href string } } `json:"values"`
				} `json:"versions"`
			}
			if json.Unmarshal(body, &doc) != nil || len(doc.Versions.Values) != 1 || len(doc.Versions.Values[0].Links) != 1 {
				return ""
			}
			return doc.Versions.Values[0].Links[0].Href
		},
		"/v3": func(body []byte) string {
			var doc struct {
				Version struct{ Links []struct{ Href string } } `json:"version"`
			}
			if json.Unmarshal(body, &doc) != nil || len(doc.Version.Links) != 1 {
				return ""
			}
			return doc.Version.Links[0].Href
		},
	} {
		req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "identity.example"
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body json.RawMessage
		err = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if got := href(body); got != want {
			t.Errorf("GET %s: self link %q; want %q (the listener's port)", path, got, want)
		}
	}
}
