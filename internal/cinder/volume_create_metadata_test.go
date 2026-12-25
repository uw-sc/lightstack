package cinder

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"testing"
)

// TestCinderVolumeCreateStoresMetadata: a volume create's `metadata` is the volume's metadata, in the
// create's answer and from then on (cinder volume/api.py create stores it with the volume); it was
// dropped.
func TestCinderVolumeCreateStoresMetadata(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	engine := servedEngine(t, "actual")
	member := polHeaders("member,reader")
	want := map[string]string{"purpose": "spec039", "tier": "gold"}

	code, raw := doReq(engine, http.MethodPost, "/v3/volumes",
		`{"volume": {"size": 1, "name": "spec039-create-metadata", "metadata": {"purpose": "spec039", "tier": "gold"}}}`, member)
	if code != http.StatusAccepted {
		t.Fatalf("create: %d %s; want 202", code, raw)
	}
	var created struct {
		Volume struct {
			ID       string            `json:"id"`
			Metadata map[string]string `json:"metadata"`
		} `json:"volume"`
	}
	if err := json.Unmarshal([]byte(raw), &created); err != nil {
		t.Fatalf("decode create: %v (%s)", err, raw)
	}
	t.Cleanup(func() {
		_, _ = testPool.Exec(context.Background(), "DELETE FROM volumes WHERE id = $1", created.Volume.ID)
	})
	if !maps.Equal(created.Volume.Metadata, want) {
		t.Errorf("create answered metadata %v; want %v", created.Volume.Metadata, want)
	}

	code, raw = doReq(engine, http.MethodGet, "/v3/volumes/"+created.Volume.ID+"/metadata", "", member)
	var shown struct {
		Metadata map[string]string `json:"metadata"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &shown) != nil {
		t.Fatalf("metadata show: %d %s", code, raw)
	}
	if !maps.Equal(shown.Metadata, want) {
		t.Errorf("stored metadata %v; want %v", shown.Metadata, want)
	}
}
