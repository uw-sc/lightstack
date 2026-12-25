package nova

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/apiversion"
	"github.com/cobaltcore-dev/lightstack/internal/neutron"
	"github.com/gin-gonic/gin"
)

// SPEC-039 US4a, FR-017, FR-017a (T061): Compute's sub-rules and field-level rules —
// contracts/compute-policy.md *Sub-rules and field-level rules*, research R14 — under both releases,
// as a member, a manager and an administrator of polP. The rules are upstream's (nova/policies/*.py,
// the same in 2026.1 and 2026.2), checked where upstream checks them: servers.py:306-310 (all_tenants),
// migrations.py:114-127 and server_migrations.py:29-81 (host fields), migrate_server.py:58-63 and
// :113-118 (host), compute/api.py:892 (zero disk), network/neutron.py:588-598 (external network),
// server_tags.py:36 (unscoped lookup), wsgi.py:538 (unknown action).

// subRuleCallers are the personas the sub-rules separate, all of polP.
var subRuleCallers = []string{"member", "manager", "admin"}

// Upstream's own refusal texts, which are not a policy message.
const (
	zeroDiskMessage         = "Only volume-backed servers are allowed for flavors with zero disk." // exception.py:1355
	resizeToZeroDiskMessage = "Server disk was unable to be resized because: " +                   // exception.py:1327
		"Resize to zero disk flavor is not allowed." // compute/api.py:4375
	externalNetworkMessage = "It is not allowed to create an interface on external network " // exception.py:926, + the network id
	noSuchActionMessage    = "There is no such action: "                                     // wsgi.py:538, + the key
)

// The sub-rules' own fixtures, beside seedNovaPolicyFixtures'.
const (
	subRuleZeroDiskFlavor  = "03900000-0000-4000-8000-000000000222" // disk 0
	subRuleZeroDiskFlavor2 = "03900000-0000-4000-8000-000000000223" // disk 0 too, a resize target
	subRuleExternalNet     = "03900000-0000-4000-8000-000000000280" // polQ's, unshared, external
)

// migrationHostKeys are the host fields upstream nulls for a caller who fails
// os_compute_api:os-migrations:index:host / …:servers:migrations:index:host (migrations.py:89-94,
// server_migrations.py:47-81: the keys stay, their values are null).
var migrationHostKeys = []string{"dest_compute", "dest_host", "dest_node", "source_compute", "source_node"}

// subRulesEngine is novaPolicyEngine with Network wired in stub mode, so a server create's requested
// networks reach their check (the pre-flight runs only with a network service).
func subRulesEngine(t *testing.T, rel apiversion.Release) *gin.Engine {
	t.Helper()
	svc, engine := novaPolicyEngine(t, rel)
	svc.SetNeutronService(neutron.NewService(testPool, rel, "stub", nil))
	return engine
}

// TestNovaSubRules: every sub-rule of the contract that Lightstack accepts the field of, under both
// releases.
func TestNovaSubRules(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	seedSubRuleExternalNetwork(t)
	for _, entry := range apiversion.Names() {
		rel, err := apiversion.Select(entry)
		if err != nil {
			t.Fatal(err)
		}
		engine := subRulesEngine(t, rel)
		t.Run(entry, func(t *testing.T) {
			t.Run("all_tenants", func(t *testing.T) { subRuleAllTenants(t, engine) })
			t.Run("os-migrations project", func(t *testing.T) { subRuleMigrationsProject(t, engine) })
			t.Run("migration host fields", func(t *testing.T) { subRuleMigrationHosts(t, engine) })
			t.Run("migrate host", func(t *testing.T) { subRuleMigrateHost(t, engine) })
			t.Run("administrator only", func(t *testing.T) { subRuleAdminOnly(t, engine) })
			t.Run("zero-disk flavor", func(t *testing.T) { subRuleZeroDisk(t, engine) })
			t.Run("external network", func(t *testing.T) { subRuleExternalNetwork(t, engine) })
			t.Run("tags unscoped", func(t *testing.T) { subRuleTagsUnscoped(t, engine) })
			t.Run("os-resetNetwork", func(t *testing.T) { subRuleResetNetwork(t, engine) })
		})
	}
}

// subRuleAllTenants: all_tenants — valueless or true — from anyone but an administrator is 403 naming
// …:index:get_all_tenants or …:detail:get_all_tenants (servers.py:306-310), no longer ignored
// (FR-017a, reversing SPEC-023 FR-005b). A false value is no opt-in at all (common.is_all_tenants).
func subRuleAllTenants(t *testing.T, engine *gin.Engine) {
	seedNovaPolicyFixtures(t)
	for path, rule := range map[string]string{
		"/v2.1/servers":        "os_compute_api:servers:index:get_all_tenants",
		"/v2.1/servers/detail": "os_compute_api:servers:detail:get_all_tenants",
	} {
		for _, q := range []string{"all_tenants", "all_tenants=", "all_tenants=1", "all_tenants=true"} {
			for _, caller := range subRuleCallers {
				what := path + "?" + q + " as " + caller
				code, body := doReq(engine, http.MethodGet, path+"?"+q, "", novaHeaders(polP, caller))
				if caller == "admin" {
					wantStatus(t, what, code, body, http.StatusOK)
					continue
				}
				assertNovaForbidden(t, what, code, body, rule)
			}
		}
		code, body := doReq(engine, http.MethodGet, path+"?all_tenants=false", "", novaHeaders(polP, "member"))
		wantStatus(t, path+"?all_tenants=false as a member", code, body, http.StatusOK)
	}
}

// subRuleMigrationsProject: GET /os-migrations is a manager's for ?project_id naming the token's own
// project; without it, or naming another, …:index:all_projects (an administrator's) is checked too
// (migrations.py:114-126). A member fails the base rule first.
func subRuleMigrationsProject(t *testing.T, engine *gin.Engine) {
	seedNovaPolicyFixtures(t)
	const (
		index       = "os_compute_api:os-migrations:index"
		allProjects = "os_compute_api:os-migrations:index:all_projects"
	)
	for _, tc := range []struct {
		caller, query string
		refused       string // the rule named, "" for allowed
	}{
		{"manager", "?project_id=" + polP, ""},
		{"manager", "", allProjects},
		{"manager", "?project_id=" + polQ, allProjects},
		{"member", "?project_id=" + polP, index},
		{"member", "", index},
		{"admin", "", ""},
		{"admin", "?project_id=" + polQ, ""},
	} {
		what := "GET /v2.1/os-migrations" + tc.query + " as " + tc.caller
		code, body := doReq(engine, http.MethodGet, "/v2.1/os-migrations"+tc.query, "", novaHeaders(polP, tc.caller))
		if tc.refused != "" {
			assertNovaForbidden(t, what, code, body, tc.refused)
			continue
		}
		wantStatus(t, what, code, body, http.StatusOK)
	}
}

// subRuleMigrationHosts: the host fields of a migration are null for anyone but an administrator, in
// /os-migrations (…:os-migrations:index:host) and in a server's list (…:servers:migrations:index:host),
// both fatal=False: the answer is 200, the keys present, their values null. An administrator reads the
// seeded hosts.
func subRuleMigrationHosts(t *testing.T, engine *gin.Engine) {
	seedNovaPolicyFixtures(t)
	for _, path := range []string{
		"/v2.1/os-migrations?project_id=" + polP,
		"/v2.1/servers/" + polServer + "/migrations",
	} {
		for _, caller := range []string{"manager", "admin"} {
			what := "GET " + path + " as " + caller
			code, body := doReq(engine, http.MethodGet, path, "", novaHeaders(polP, caller))
			wantStatus(t, what, code, body, http.StatusOK)
			m := seededMigration(t, what, body)
			if m == nil {
				continue
			}
			if caller == "admin" {
				if m["source_node"] != "spec039-src" || m["dest_node"] != "spec039-dst" {
					t.Errorf("%s: source_node %v, dest_node %v; an administrator reads the hosts", what, m["source_node"], m["dest_node"])
				}
				continue
			}
			for _, k := range migrationHostKeys {
				v, present := m[k]
				if v != nil || !present && (k == "source_node" || k == "dest_node") {
					t.Errorf("%s: %s = %v (present %v); want present and null for a non-administrator", what, k, v, present)
				}
			}
		}
	}
}

// seededMigration is polMig's entry in a migrations list, nil (and the test failed) when absent.
func seededMigration(t *testing.T, what, body string) map[string]any {
	t.Helper()
	var list struct {
		Migrations []map[string]any `json:"migrations"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Errorf("%s: %v in %s", what, err, body)
		return nil
	}
	for _, m := range list.Migrations {
		if m["id"] == polMig {
			return m
		}
	}
	t.Errorf("%s: the seeded migration %s is not listed: %s", what, polMig, body)
	return nil
}

// subRuleMigrateHost: a migrate naming host checks …:migrate:host instead of …:migrate, and an
// os-migrateLive with a non-null host …:migrate_live:host instead of …:migrate_live
// (migrate_server.py:58-63, :113-118): a manager migrates without a host and is refused with one; a
// member is refused naming whichever rule the body selected. migrate's host exists from 2.56.
func subRuleMigrateHost(t *testing.T, engine *gin.Engine) {
	const root = "os_compute_api:os-migrate-server:"
	for _, tc := range []struct {
		body, rule string
		hostRule   bool   // the rule is the :host one (an administrator's), else the manager's base rule
		version    string // the microversion the body is sent at
	}{
		{`{"migrate": null}`, root + "migrate", false, "2.56"},
		{`{"migrate": {}}`, root + "migrate", false, "2.56"},
		{`{"migrate": {"host": "spec039-host"}}`, root + "migrate:host", true, "2.56"},
		// Below 2.56 migrate has no host: the field is not read, so the base rule is checked.
		{`{"migrate": {"host": "spec039-host"}}`, root + "migrate", false, "2.55"},
		{`{"os-migrateLive": {"host": null, "block_migration": "auto"}}`, root + "migrate_live", false, "2.56"},
		{`{"os-migrateLive": {"host": "spec039-host", "block_migration": "auto"}}`, root + "migrate_live:host", true, "2.56"},
	} {
		for _, caller := range subRuleCallers {
			seedNovaPolicyFixtures(t)
			h := novaHeaders(polP, caller)
			h["X-OpenStack-Nova-API-Version"] = tc.version
			what := tc.body + " at " + tc.version + " as " + caller
			code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", tc.body, h)
			if caller == "member" || caller == "manager" && tc.hostRule {
				assertNovaForbidden(t, what, code, body, tc.rule)
				continue
			}
			notRefused(t, what, code, body)
		}
	}
}

// subRuleAdminOnly: server diagnostics, the availability-zone detail, shelveOffload and a server
// migration's show are an administrator's (FR-017): a manager and a member are refused naming the
// rule.
func subRuleAdminOnly(t *testing.T, engine *gin.Engine) {
	for _, tc := range []struct {
		method, path, body, rule string
	}{
		{http.MethodGet, "/v2.1/servers/" + polServer + "/diagnostics", "", "os_compute_api:os-server-diagnostics"},
		{http.MethodGet, "/v2.1/os-availability-zone/detail", "", "os_compute_api:os-availability-zone:detail"},
		{http.MethodPost, "/v2.1/servers/" + polServer + "/action", novaActionBodies["shelveOffload"], "os_compute_api:os-shelve:shelve_offload"},
		{http.MethodGet, "/v2.1/servers/" + polServer + "/migrations/" + polMig, "", "os_compute_api:servers:migrations:show"},
	} {
		// The persona is the contract's (novaRules), not a second copy that could drift from it.
		if novaRules[tc.rule] != "admin" {
			t.Fatalf("%s: the contract's tables give %s to %q, not an administrator", tc.path, tc.rule, novaRules[tc.rule])
		}
		for _, caller := range subRuleCallers {
			seedNovaPolicyFixtures(t)
			what := tc.method + " " + tc.path + " " + tc.body + " as " + caller
			code, body := doReq(engine, tc.method, tc.path, tc.body, novaHeaders(polP, caller))
			if caller == "admin" {
				notRefused(t, what, code, body)
				continue
			}
			assertNovaForbidden(t, what, code, body, tc.rule)
		}
	}
}

// subRuleZeroDisk: an image-backed server of a flavor with disk 0 is an administrator's
// (…:servers:create:zero_disk_flavor, fatal=False, compute/api.py:892): anyone else gets 403 with
// BootFromVolumeRequiredForZeroDiskFlavor's own text, and nothing is created. A volume-backed server
// of the same flavor is a member's: the rule guards an image-backed root disk only (root_bdm.is_volume).
func subRuleZeroDisk(t *testing.T, engine *gin.Engine) {
	const name = "spec039-zero-disk-server"
	body := `{"server": {"name": "` + name + `", "flavorRef": "` + subRuleZeroDiskFlavor + `", "imageRef": "` + polImage + `"}}`
	for _, caller := range subRuleCallers {
		seedSubRuleZeroDiskFlavor(t)
		what := "POST /v2.1/servers, zero-disk flavor, image-backed, as a " + caller
		code, resp := doReq(engine, http.MethodPost, "/v2.1/servers", body, novaHeaders(polP, caller))
		if caller == "admin" {
			wantStatus(t, what, code, resp, http.StatusAccepted)
			continue
		}
		assertNovaFault(t, what, code, resp, http.StatusForbidden, "forbidden", zeroDiskMessage)
		var n int
		if err := testPool.QueryRow(context.Background(),
			"SELECT count(*) FROM instances WHERE name = $1", name).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d servers created (%v); a refused create creates none", what, n, err)
		}
	}

	seedSubRuleZeroDiskFlavor(t)
	bfv := `{"server": {"name": "spec039-zero-disk-bfv", "flavorRef": "` + subRuleZeroDiskFlavor +
		`", "block_device_mapping_v2": [{"uuid": "` + polVol + `", "boot_index": 0, "source_type": "volume", "destination_type": "volume"}]}}`
	code, resp := doReq(engine, http.MethodPost, "/v2.1/servers", bfv, novaHeaders(polP, "member"))
	wantStatus(t, "POST /v2.1/servers, zero-disk flavor, volume-backed, as a member", code, resp, http.StatusAccepted)

	subRuleZeroDiskResize(t, engine)
	subRuleZeroDiskRebuild(t, engine)
}

// subRuleZeroDiskResize: a resize of an image-backed server from a flavor with disk onto one of disk 0
// is refused for everyone, administrators included, before the zero-disk rule is consulted: upstream
// raises CannotResizeDisk (compute/api.py:4366-4376), which servers.py:1200-1210 answers 400. Only a
// server already on a disk-0 flavor reaches the rule (compute/api.py:4430-4433 →
// _validate_flavor_image_nostatus, :892-894): 403 with its text for anyone but an administrator. A
// refusal leaves the server's flavor alone and writes no action record. A volume-backed server is
// exempt from both (api.py:4370-4373, :4423).
func subRuleZeroDiskResize(t *testing.T, engine *gin.Engine) {
	resize := `{"resize": {"flavorRef": "` + subRuleZeroDiskFlavor + `"}}`
	for _, caller := range subRuleCallers {
		seedSubRuleZeroDiskFlavor(t)
		what := "resize from disk 1 onto a zero-disk flavor, image-backed, as a " + caller
		before := instanceActionCount(t)
		code, resp := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", resize, novaHeaders(polP, caller))
		assertNovaFault(t, what, code, resp, http.StatusBadRequest, "badRequest", resizeToZeroDiskMessage)
		assertResizeRefused(t, what, polFlavor, before)
	}

	resize2 := `{"resize": {"flavorRef": "` + subRuleZeroDiskFlavor2 + `"}}`
	for _, caller := range subRuleCallers {
		seedSubRuleZeroDiskFlavor(t)
		execSubRuleFixture(t, "UPDATE instances SET flavor_id = $1 WHERE id = $2", subRuleZeroDiskFlavor, polServer)
		what := "resize from disk 0 onto another zero-disk flavor, image-backed, as a " + caller
		before := instanceActionCount(t)
		code, resp := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", resize2, novaHeaders(polP, caller))
		if caller == "admin" {
			wantStatus(t, what, code, resp, http.StatusAccepted)
			continue
		}
		assertNovaFault(t, what, code, resp, http.StatusForbidden, "forbidden", zeroDiskMessage)
		assertResizeRefused(t, what, subRuleZeroDiskFlavor, before)
	}

	seedSubRuleZeroDiskFlavor(t)
	execSubRuleFixture(t, "UPDATE instances SET image_id = NULL WHERE id = $1", polServer)
	code, resp := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", resize, novaHeaders(polP, "member"))
	wantStatus(t, "resize onto a zero-disk flavor, volume-backed, as a member", code, resp, http.StatusAccepted)
}

// assertResizeRefused fails unless the server still has flavor and its action records still number
// before: a refused resize changes nothing and is not recorded.
func assertResizeRefused(t *testing.T, what, flavor string, before int) {
	t.Helper()
	var got string
	if err := testPool.QueryRow(context.Background(),
		"SELECT flavor_id::text FROM instances WHERE id = $1", polServer).Scan(&got); err != nil || got != flavor {
		t.Errorf("%s: flavor %s (%v); a refused resize keeps %s", what, got, err, flavor)
	}
	if after := instanceActionCount(t); after != before {
		t.Errorf("%s: %d action records, %d before; a refused action leaves none", what, after, before)
	}
}

// subRuleZeroDiskRebuild: a rebuild of an image-backed server whose flavor has disk 0 checks the
// rule too (compute/api.py:3803, _checks_for_create_and_rebuild → _validate_flavor_image).
func subRuleZeroDiskRebuild(t *testing.T, engine *gin.Engine) {
	rebuild := `{"rebuild": {"imageRef": "` + polImage + `"}}`
	for _, caller := range subRuleCallers {
		seedSubRuleZeroDiskFlavor(t)
		execSubRuleFixture(t, "UPDATE instances SET flavor_id = $1 WHERE id = $2", subRuleZeroDiskFlavor, polServer)
		what := "rebuild on a zero-disk flavor, image-backed, as a " + caller
		before := instanceActionCount(t)
		code, resp := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", rebuild, novaHeaders(polP, caller))
		if caller == "admin" {
			notRefused(t, what, code, resp)
			continue
		}
		assertNovaFault(t, what, code, resp, http.StatusForbidden, "forbidden", zeroDiskMessage)
		if after := instanceActionCount(t); after != before {
			t.Errorf("%s: %d action records, %d before; a refused action leaves none", what, after, before)
		}
	}
}

// execSubRuleFixture changes a seeded fixture.
func execSubRuleFixture(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := testPool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// seedSubRuleZeroDiskFlavor seeds the policy fixtures and the zero-disk flavor beside them.
func seedSubRuleZeroDiskFlavor(t *testing.T) {
	t.Helper()
	seedNovaPolicyFixtures(t)
	if _, err := testPool.Exec(context.Background(),
		"INSERT INTO flavors (id, name, vcpus, ram_mb, disk_gb, is_public) VALUES ($1, 'spec039-zero-disk', 1, 512, 0, true)",
		subRuleZeroDiskFlavor); err != nil {
		t.Fatalf("seed the zero-disk flavor: %v", err)
	}
	if _, err := testPool.Exec(context.Background(),
		"INSERT INTO flavors (id, name, vcpus, ram_mb, disk_gb, is_public) VALUES ($1, 'spec039-zero-disk2', 2, 1024, 0, true)",
		subRuleZeroDiskFlavor2); err != nil {
		t.Fatalf("seed the second zero-disk flavor: %v", err)
	}
}

// subRuleExternalNetwork: an interface on an unshared external network is an administrator's
// (network:attach_external_network, fatal=False, network/neutron.py:588-598), at boot and on
// os-interface alike: anyone else gets 403 with ExternalNetworkAttachForbidden's own text.
func subRuleExternalNetwork(t *testing.T, engine *gin.Engine) {
	for _, tc := range []struct {
		path, body string
		allowed    int
	}{
		{"/v2.1/servers", `{"server": {"name": "spec039-external", "flavorRef": "` + polFlavor + `", "imageRef": "` + polImage +
			`", "networks": [{"uuid": "` + subRuleExternalNet + `"}]}}`, http.StatusAccepted},
		{"/v2.1/servers/" + polServer + "/os-interface", `{"interfaceAttachment": {"net_id": "` + subRuleExternalNet + `"}}`, http.StatusOK},
	} {
		for _, caller := range subRuleCallers {
			seedNovaPolicyFixtures(t)
			clearSubRuleExternalPorts(t)
			what := "POST " + tc.path + " on an unshared external network as a " + caller
			code, body := doReq(engine, http.MethodPost, tc.path, tc.body, novaHeaders(polP, caller))
			if caller == "admin" {
				wantStatus(t, what, code, body, tc.allowed)
				continue
			}
			assertNovaFault(t, what, code, body, http.StatusForbidden, "forbidden", externalNetworkMessage+subRuleExternalNet)
		}
	}
}

// seedSubRuleExternalNetwork creates polQ's unshared external network, with a subnet, and removes it
// and what was attached to it at the end.
func seedSubRuleExternalNetwork(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(func() {
		clearSubRuleExternalPorts(t)
		for _, q := range []string{
			"DELETE FROM subnets WHERE network_id = $1",
			"DELETE FROM networks WHERE id = $1",
		} {
			_, _ = testPool.Exec(ctx, q, subRuleExternalNet)
		}
	})
	for _, s := range []string{
		`INSERT INTO networks (id, name, project_id, status, admin_state_up, shared, external)
		 VALUES ($1, 'spec039-external', $2, 'ACTIVE', true, false, true)`,
		`INSERT INTO subnets (id, name, network_id, project_id, cidr, gateway_ip, ip_version, enable_dhcp, created_at, updated_at)
		 VALUES ('03900000-0000-4000-8000-000000000281', 'spec039-external-subnet', $1, $2, '10.239.0.0/24', '10.239.0.1', 4, false, now(), now())`,
	} {
		if _, err := testPool.Exec(ctx, s, subRuleExternalNet, polQ); err != nil {
			t.Fatalf("seed the external network: %v", err)
		}
	}
}

// clearSubRuleExternalPorts removes the ports an allowed caller made on the external network: they
// name polServer, which the fixtures recreate under the same id.
func clearSubRuleExternalPorts(t *testing.T) {
	t.Helper()
	for _, q := range []string{
		"DELETE FROM interface_attachments WHERE port_id IN (SELECT id FROM ports WHERE network_id = $1)",
		"DELETE FROM ports WHERE network_id = $1",
	} {
		if _, err := testPool.Exec(context.Background(), q, subRuleExternalNet); err != nil {
			t.Errorf("clear the external network's ports: %v", err)
		}
	}
}

// subRuleTagsUnscoped: the tag routes look the server up by uuid alone (server_tags.py:36), so a
// caller of another project gets 403 naming the tag rule, not 404; an administrator of that project
// passes; a server that does not exist is 404.
func subRuleTagsUnscoped(t *testing.T, engine *gin.Engine) {
	seedNovaPolicyFixtures(t)
	const rule = "os_compute_api:os-server-tags:index"
	for _, caller := range subRuleCallers {
		what := "GET another project's server's tags as a " + caller
		code, body := doReq(engine, http.MethodGet, "/v2.1/servers/"+polServer+"/tags", "", novaHeaders(polQ, caller))
		if caller == "admin" {
			wantStatus(t, what, code, body, http.StatusOK)
			continue
		}
		assertNovaForbidden(t, what, code, body, rule)
	}
	code, body := doReq(engine, http.MethodGet, "/v2.1/servers/"+polGone+"/tags", "", novaHeaders(polQ, "member"))
	wantStatus(t, "GET an absent server's tags as a member", code, body, http.StatusNotFound)
}

// subRuleResetNetwork: os-resetNetwork is no upstream key (its resetNetwork was removed in 23.0.0), so
// the dispatcher answers 400 "There is no such action: os-resetNetwork" for every caller, before any
// lookup (wsgi.py:538).
func subRuleResetNetwork(t *testing.T, engine *gin.Engine) {
	const key = "os-resetNetwork"
	for _, id := range []string{polServer, polGone} {
		for _, caller := range subRuleCallers {
			seedNovaPolicyFixtures(t)
			what := key + " on " + id + " as " + caller
			code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+id+"/action", novaActionBodies[key], novaHeaders(polP, caller))
			assertNovaFault(t, what, code, body, http.StatusBadRequest, "badRequest", noSuchActionMessage+key)
		}
	}
}

// TestServerActionTablesMatchTheRules: every key POST /servers/{id}/action serves has a handler —
// a console action, a server action or a lifecycle action — and every handler a served key.
func TestServerActionTablesMatchTheRules(t *testing.T) {
	handled := map[string]bool{}
	for key := range consoleActions {
		handled[key] = true
	}
	for key := range serverActions {
		handled[key] = true
	}
	for key := range lifecycleActions {
		handled[key] = true
	}
	for key := range serverActionRules {
		if !handled[key] {
			t.Errorf("served action %q has no handler", key)
		}
	}
	for key := range handled {
		if _, served := serverActionRules[key]; !served {
			t.Errorf("handled action %q is not served (no rule in serverActionRules)", key)
		}
	}
}

// TestServerActionUnwiredKey: a served key without a handler is the dispatcher's defect, answered 500
// before the server is looked up, recorded or touched.
func TestServerActionUnwiredKey(t *testing.T) {
	requireDB(t)
	seedNovaPolicyProjects(t)
	rel, err := apiversion.Select(apiversion.Names()[0])
	if err != nil {
		t.Fatal(err)
	}
	_, engine := novaPolicyEngine(t, rel)
	const key = "spec039-unwired"
	serverActionRules[key] = rule("spec039:unwired", anyCaller)
	t.Cleanup(func() { delete(serverActionRules, key) })

	seedNovaPolicyFixtures(t)
	code, body := doReq(engine, http.MethodPost, "/v2.1/servers/"+polServer+"/action", `{"`+key+`": null}`, novaHeaders(polP, "member"))
	wantStatus(t, "POST "+key, code, body, http.StatusInternalServerError)
	var actions int
	var status string
	if err := testPool.QueryRow(context.Background(),
		"SELECT (SELECT count(*) FROM instance_actions WHERE instance_id = $1), status FROM instances WHERE id = $1",
		polServer).Scan(&actions, &status); err != nil || actions != 1 || status != "ACTIVE" {
		t.Errorf("POST %s: %d actions, status %q (%v); want the seeded 1 and ACTIVE", key, actions, status, err)
	}
}

// notRefused fails on a 403: the caller passes the rule, whatever the operation then answers.
func notRefused(t *testing.T, what string, code int, body string) {
	t.Helper()
	if code == http.StatusForbidden {
		t.Errorf("%s: refused %d %s; want allowed", what, code, body)
	}
}

// assertNovaFault fails unless the answer is status in Compute's fault envelope,
// {"<kind>": {"code": <status>, "message": <message>}}, with exactly message.
func assertNovaFault(t *testing.T, what string, code int, body string, status int, kind, message string) {
	t.Helper()
	var f map[string]struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	err := json.Unmarshal([]byte(body), &f)
	if got, ok := f[kind]; code != status || err != nil || len(f) != 1 || !ok || got.Code != status || got.Message != message {
		t.Errorf("%s: %d %s; want %d {%q: {\"code\": %d, \"message\": %q}}", what, code, body, status, kind, status, message)
	}
}
