package cinder

import (
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/apiversion/apiversiontest"
	"github.com/cobaltcore-dev/lightstack/internal/reservation"
	"github.com/gin-gonic/gin"
)

// assertBlockStorageDocuments: GET / lists want, and GET /v3 is it, under rel.
func assertBlockStorageDocuments(t *testing.T, label string, rel apiversion.Release, want map[string]any) {
	t.Helper()
	svc := NewService(nil, rel, "stub", "", "", reservation.NewOwner(nil, "test-node"))
	r := apiversiontest.Engine(map[string]gin.HandlerFunc{"/": svc.GetVersions, "/v3": svc.GetVersionV3})
	apiversiontest.AssertDocument(t, label+" GET /", apiversiontest.Get(r, "/", nil).Body.Bytes(),
		map[string]any{"versions": []any{want}})
	apiversiontest.AssertDocument(t, label+" GET /v3", apiversiontest.Get(r, "/v3", nil).Body.Bytes(),
		map[string]any{"version": want})
}

func TestBlockStorageVersionDocuments(t *testing.T) {
	for label, rel := range apiversiontest.Entries(t) {
		t.Run(label, func(t *testing.T) {
			assertBlockStorageDocuments(t, label, rel, apiversiontest.BlockStorageVersion(rel.BlockStorage.Version))
		})
	}
}

// SPEC-039 FR-001, FR-002, SC-006: under both values Block Storage's documents are upstream's
// (cinder/api/versions.py, both releases): maximum 3.71, minimum 3.0, updated 2023-08-31T00:00:00Z.
func TestBlockStorageVersionDocumentsAreUpstreams(t *testing.T) {
	want := map[string]any{
		"id": "v3.0", "status": "CURRENT", "version": "3.71", "min_version": "3.0",
		"updated": "2023-08-31T00:00:00Z",
		"media-types": []any{map[string]any{
			"base": "application/json", "type": "application/vnd.openstack.volume+json;version=3",
		}},
	}
	for _, name := range apiversion.Names() {
		rel, err := apiversion.Select(name)
		if err != nil {
			t.Fatal(err)
		}
		assertBlockStorageDocuments(t, name, rel, want)
	}
}
