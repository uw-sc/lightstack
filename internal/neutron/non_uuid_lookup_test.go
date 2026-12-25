package neutron

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// TestShowOfANonUUIDIDIsNotFound: an id that is not a UUID names nothing, so a show answers 404 as for
// any other absent id. The columns are uuid on PostgreSQL, where binding the raw id failed the read and
// answered 500; SQLite cannot show the difference.
func TestShowOfANonUUIDIDIsNotFound(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	hdr := map[string]string{"X-Test-Project": createTestProject(t, "spec039-nonuuid"), "X-Test-Roles": "admin"}
	for _, path := range []string{
		"/v2.0/address-scopes/not-a-uuid",
		"/v2.0/qos/policies/not-a-uuid",
		"/v2.0/floatingips/" + uuid.NewString() + "/port_forwardings/not-a-uuid",
		"/v2.0/floatingips/not-a-uuid/port_forwardings/" + uuid.NewString(),
	} {
		if code, body := doReq(r, http.MethodGet, path, hdr); code != http.StatusNotFound {
			t.Errorf("GET %s: %d %s; want 404", path, code, body)
		}
	}
}
