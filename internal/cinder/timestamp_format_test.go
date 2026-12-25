package cinder

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
)

// Every Block Storage body renders its times as upstream does, oslo.serialization's
// PERFECT_TIME_FORMAT: microseconds and no offset (timestampLayout). An offset is what gophercloud
// cannot parse: backups.Create(…).Extract() failed on one.
func TestCinderTimestampFormat(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	engine := servedEngine(t, apiversion.Actual)
	hdr := polHeaders("admin,member,reader")

	for _, r := range []struct{ method, path, body string }{
		{http.MethodGet, "/v3/volumes/" + polVol, ""},
		{http.MethodPut, "/v3/" + polP + "/volumes/" + polVol, cinderBodies["PUT /v3/volumes/:id"]},
		{http.MethodGet, "/v3/snapshots/" + polSnap, ""},
		{http.MethodGet, "/v3/backups/" + polBack, ""},
		{http.MethodGet, "/v3/backups/detail", ""},
		{http.MethodPost, "/v3/backups", cinderBodies["POST /v3/backups"]},
		{http.MethodGet, "/v3/groups/" + polGroup, ""},
		{http.MethodGet, "/v3/groups/detail", ""},
		{http.MethodPost, "/v3/groups", cinderBodies["POST /v3/groups"]},
		{http.MethodPut, "/v3/groups/" + polGroup, cinderBodies["PUT /v3/groups/:id"]},
		{http.MethodGet, "/v3/os-volume-transfer/" + polXfer, ""},
		{http.MethodGet, "/v3/os-volume-transfer", ""},
		{http.MethodPost, "/v3/os-volume-transfer", cinderBodies["POST /v3/os-volume-transfer"]},
		{http.MethodPost, "/v3/os-volume-manage", cinderBodies["POST /v3/os-volume-manage"]},
		{http.MethodPost, "/v3/os-snapshot-manage", cinderBodies["POST /v3/os-snapshot-manage"]},
	} {
		seedPolicyFixtures(t)
		what := r.method + " " + r.path
		code, body := doReq(engine, r.method, r.path, r.body, hdr)
		if code >= 300 {
			t.Errorf("%s: %d %s; want a 2xx", what, code, body)
			continue
		}
		var doc any
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("%s: %v in %s", what, err, body)
		}
		found := 0
		walkTimes(doc, func(key, value string) {
			found++
			if _, err := time.Parse(timestampLayout, value); err != nil {
				t.Errorf("%s: %s = %q; want upstream's %s", what, key, value, timestampLayout)
			}
		})
		if found == 0 {
			t.Errorf("%s: %s names no time", what, body)
		}
	}
}

// walkTimes calls f with every string-valued member of doc whose key ends in _at.
func walkTimes(doc any, f func(key, value string)) {
	switch v := doc.(type) {
	case map[string]any:
		for k, member := range v {
			if s, ok := member.(string); ok && strings.HasSuffix(k, "_at") {
				f(k, s)
				continue
			}
			walkTimes(member, f)
		}
	case []any:
		for _, item := range v {
			walkTimes(item, f)
		}
	}
}

// Every time a body renders is UTC, whatever the host's zone: upstream's are, and the layout carries
// no offset to say otherwise. A create answered from the clock and a read of the stored row agree.
func TestCinderTimestampsAreUTC(t *testing.T) {
	requireDB(t)
	seedPolicyProject(t)
	origLocal := time.Local
	time.Local = time.FixedZone("spec039-utc+2", 2*60*60)
	t.Cleanup(func() { time.Local = origLocal })
	engine := servedEngine(t, apiversion.Actual)
	hdr := polHeaders("admin,member,reader")

	for _, r := range []struct{ method, path, body string }{
		{http.MethodPut, "/v3/volumes/" + polVol, cinderBodies["PUT /v3/volumes/:id"]},
		{http.MethodPost, "/v3/backups", cinderBodies["POST /v3/backups"]},
		{http.MethodPost, "/v3/groups", cinderBodies["POST /v3/groups"]},
		{http.MethodPost, "/v3/os-volume-transfer", cinderBodies["POST /v3/os-volume-transfer"]},
		{http.MethodPost, "/v3/os-volume-manage", cinderBodies["POST /v3/os-volume-manage"]},
		{http.MethodPost, "/v3/os-snapshot-manage", cinderBodies["POST /v3/os-snapshot-manage"]},
		{http.MethodGet, "/v3/os-services", ""},
	} {
		seedPolicyFixtures(t)
		what := r.method + " " + r.path
		code, body := doReq(engine, r.method, r.path, r.body, hdr)
		var doc any
		if code >= 300 || json.Unmarshal([]byte(body), &doc) != nil {
			t.Errorf("%s: %d %s; want a 2xx JSON body", what, code, body)
			continue
		}
		now := time.Now().UTC()
		walkTimes(doc, func(key, value string) {
			if key == "created_at" && r.method == http.MethodPut {
				return // the seeded row's, not now
			}
			at, err := time.Parse(timestampLayout, value)
			if err != nil || at.Sub(now).Abs() > time.Minute {
				t.Errorf("%s: %s = %q; want UTC now (%s)", what, key, value, now.Format(timestampLayout))
			}
		})
	}
}
