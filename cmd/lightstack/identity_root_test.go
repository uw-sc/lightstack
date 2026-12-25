package main

import (
	"encoding/json"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion/apiversiontest"
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/cobaltcore-dev/lightstack/internal/health"
	"github.com/cobaltcore-dev/lightstack/internal/keystone"
	"github.com/rs/zerolog"
)

// TestIdentityRootDocument pins SPEC-036 FR-009 for Identity's root document, served by
// keystone.Service.RegisterRoutes since SPEC-039 (every route through the policy wrapper). Its self
// link is derived from the request, as GET /v3's is (common.BaseURL), no longer
// http://localhost:<port>/v3.
func TestIdentityRootDocument(t *testing.T) {
	cfg := &common.Config{Keystone: common.KeystoneConfig{Port: 35357}}
	for label, rel := range apiversiontest.Entries(t) {
		t.Run(label, func(t *testing.T) {
			auth := keystone.NewAuthService(nil, "test", 0)
			srv := createKeystoneServer(cfg, keystone.NewService(nil, rel, auth), auth, health.New(zerolog.Nop()))
			body := apiversiontest.Get(srv.Handler, "/", nil).Body.Bytes()
			apiversiontest.AssertDocument(t, label+" GET /", body, apiversiontest.IdentityRoot(rel.Identity.Version))
			var doc struct {
				Versions struct {
					Values []struct {
						Links []struct{ Href, Rel string } `json:"links"`
					} `json:"values"`
				} `json:"versions"`
			}
			if err := json.Unmarshal(body, &doc); err != nil || len(doc.Versions.Values) != 1 {
				t.Fatalf("%s: %v %s", label, err, body)
			}
			links := doc.Versions.Values[0].Links
			if len(links) != 1 || links[0].Href != "http://example.com:35357/v3" || links[0].Rel != "self" {
				t.Errorf("%s: links = %+v; want the one self link http://example.com:35357/v3 (the request's host)", label, links)
			}
		})
	}
}
