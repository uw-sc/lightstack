package neutron

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// TestFloatingIPAssociateChecksUpdateRule: an update that associates a port checks update_floatingip on
// the floating IP's project before the port is looked at, inside the association's transaction: a reader
// of the project is refused 403 and nothing changes.
func TestFloatingIPAssociateChecksUpdateRule(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	p := createTestProject(t, "spec039-fipassoc")
	external := seedExternalNetwork(t, "spec039-fipassoc-ext-"+uuid.NewString()[:6], p, false, true)
	private := seedExternalNetwork(t, "spec039-fipassoc-net-"+uuid.NewString()[:6], p, false, false)
	t.Cleanup(func() { mustExec(t, "DELETE FROM ports WHERE network_id = $1", private) })
	port := seedPortOf(t, private, p, fmt.Sprintf("fa:16:3e:39:fa:%02x", rand.IntN(250)))
	fip := uuid.NewString()
	mustExec(t, `INSERT INTO floating_ips (id, project_id, floating_network_id, floating_ip_address, status)
		VALUES ($1, $2, $3, $4, 'DOWN')`, fip, p, external, fmt.Sprintf("100.64.%d.%d", rand.IntN(250), 2+rand.IntN(250)))
	t.Cleanup(func() { mustExec(t, "DELETE FROM floating_ips WHERE id = $1", fip) })

	code, body := doJSONReq(r, http.MethodPut, "/v2.0/floatingips/"+fip, `{"floatingip":{"port_id":"`+port+`"}}`,
		map[string]string{"X-Test-Project": p, "X-Test-Roles": "reader"})
	if code != http.StatusForbidden {
		t.Fatalf("associate as a reader: %d %s; want 403", code, body)
	}
	assertNeutronError(t, body, "PolicyNotAuthorized", "rule:update_floatingip is disallowed by policy")
	var associated *string
	if err := testPool.QueryRow(t.Context(), "SELECT port_id::text FROM floating_ips WHERE id = $1", fip).Scan(&associated); err != nil || associated != nil {
		t.Errorf("port_id %v (%v) after the refusal; want none", associated, err)
	}
}

// TestFloatingIPAssociateAnotherProjectsPort: the port is looked up as its show reads it — its project's,
// its network owner's, any project's for an administrator or a service — and one of a project other than
// the floating IP's is 400, unless the caller is an administrator (neutron/db/l3_db.py
// _internal_fip_assoc_data: get_port in the caller's context, then the is_admin check). A port the caller
// cannot read stays 404 (SRC-28).
func TestFloatingIPAssociateAnotherProjectsPort(t *testing.T) {
	requireDB(t)
	r := newNeutronTestRouter()
	p, q := createTestProject(t, "spec039-fipother-p"), createTestProject(t, "spec039-fipother-q")
	external := seedExternalNetwork(t, "spec039-fipother-ext-"+uuid.NewString()[:6], q, false, true)
	qNet := seedExternalNetwork(t, "spec039-fipother-q-"+uuid.NewString()[:6], q, false, false)
	pNet := seedExternalNetwork(t, "spec039-fipother-p-"+uuid.NewString()[:6], p, false, false)
	t.Cleanup(func() { mustExec(t, "DELETE FROM ports WHERE network_id IN ($1, $2)", qNet, pNet) })
	onOwnersNet := seedPortOf(t, qNet, p, fmt.Sprintf("fa:16:3e:39:fb:%02x", rand.IntN(250)))
	unreadable := seedPortOf(t, pNet, p, fmt.Sprintf("fa:16:3e:39:fc:%02x", rand.IntN(250)))
	fip := uuid.NewString()
	mustExec(t, `INSERT INTO floating_ips (id, project_id, floating_network_id, floating_ip_address, status)
		VALUES ($1, $2, $3, $4, 'DOWN')`, fip, q, external, fmt.Sprintf("100.65.%d.%d", rand.IntN(250), 2+rand.IntN(250)))
	t.Cleanup(func() { mustExec(t, "DELETE FROM floating_ips WHERE project_id = $1", q) })

	member := map[string]string{"X-Test-Project": q, "X-Test-Roles": "member,reader"}
	service := map[string]string{"X-Test-Project": q, "X-Test-Roles": "service,member,reader"}
	differentProject := func(port string) string {
		return "Bad floatingip request: Cannot process floating IP association with Port " + port +
			", since that port is owned by a different project."
	}
	for _, c := range []struct {
		name, method, path, port string
		hdr                      map[string]string
		want                     int
	}{
		{"the network owner associates", http.MethodPut, "/v2.0/floatingips/" + fip, onOwnersNet, member, http.StatusBadRequest},
		{"the network owner creates", http.MethodPost, "/v2.0/floatingips", onOwnersNet, member, http.StatusBadRequest},
		{"a service associates", http.MethodPut, "/v2.0/floatingips/" + fip, unreadable, service, http.StatusBadRequest},
		{"a member names a port it cannot read", http.MethodPut, "/v2.0/floatingips/" + fip, unreadable, member, http.StatusNotFound},
	} {
		body := `{"floatingip":{"port_id":"` + c.port + `"}}`
		if c.method == http.MethodPost {
			body = `{"floatingip":{"floating_network_id":"` + external + `","port_id":"` + c.port + `"}}`
		}
		code, got := doJSONReq(r, c.method, c.path, body, c.hdr)
		if code != c.want {
			t.Errorf("%s: %d %s; want %d", c.name, code, got, c.want)
			continue
		}
		if c.want == http.StatusBadRequest {
			assertNeutronError(t, got, "BadRequest", differentProject(c.port))
		}
	}
	var associated *string
	if err := testPool.QueryRow(t.Context(), "SELECT port_id::text FROM floating_ips WHERE id = $1", fip).Scan(&associated); err != nil || associated != nil {
		t.Errorf("port_id %v (%v) after the refusals; want none", associated, err)
	}
}
