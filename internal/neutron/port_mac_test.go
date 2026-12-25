package neutron

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// A port's mac_address as upstream checks it: on create and update a value that is not a 48-bit MAC, or
// is all zeros or broadcast, is 400 before anything is looked up (neutron_lib validate_mac_address); a
// MAC another port of the network has is 409 MacAddressInUse; an update is refused on a bound port
// (PortBound) and on a network:* port (UnsupportedPortDeviceOwner), in that order; a MAC change moves
// the port's VXLAN forwarding row to the new MAC, and its network's DHCP, undone when that cannot be
// converged. A fixed_ips entry that names neither a subnet nor an address is 400 before any lookup too.
func TestPortMACAddress(t *testing.T) {
	requireDB(t)
	r, svc := newNeutronTestRouterWithService()
	fdb := &fakeFDB{}
	svc.fdb = fdb
	// update_port:mac_address is manager on the port's network (§3.1); create_port:mac_address member.
	hdr := map[string]string{"X-Test-Project": seededProjectID, "X-Test-Roles": "manager"}
	network := seedNetwork(t, "spec039-mac-"+uuid.NewString()[:6])
	t.Cleanup(func() { mustExec(t, "DELETE FROM ports WHERE network_id = $1", network) })
	mac := func(n int) string { return fmt.Sprintf("fa:16:3e:39:4d:%02x", n) }
	port := func(t *testing.T, mac, host, owner string) string {
		t.Helper()
		id := uuid.NewString()
		mustExec(t, `INSERT INTO ports (id, name, network_id, project_id, mac_address, status, fixed_ips, binding_host_id, device_owner)
			VALUES ($1, 'spec039-mac', $2, $3, $4, 'DOWN', '[]'::jsonb, NULLIF($5, ''), NULLIF($6, ''))`,
			id, network, seededProjectID, mac, host, owner)
		return id
	}
	storedMAC := func(t *testing.T, id string) string {
		t.Helper()
		var got string
		if err := testPool.QueryRow(context.Background(), "SELECT mac_address FROM ports WHERE id = $1", id).Scan(&got); err != nil {
			t.Fatalf("read port %s: %v", id, err)
		}
		return got
	}
	port(t, mac(1), "", "") // the MAC the network already has

	t.Run("create refuses a value that is not a usable MAC", func(t *testing.T) {
		for _, value := range []string{"fa:16:3e:zz:00:01", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "fa:16:3e:00:00:00:00:01"} {
			code, body := doJSONReq(r, http.MethodPost, "/v2.0/ports",
				`{"port":{"network_id":"`+network+`","name":"spec039-mac-bad","mac_address":"`+value+`"}}`, hdr)
			want := "Invalid input for mac_address. Reason: '" + value + "' is not a valid MAC address."
			if code != http.StatusBadRequest || neutronErrorMessage(t, body) != want {
				t.Errorf("create with mac_address %q: %d %s; want 400 %q", value, code, body, want)
			}
		}
		var n int
		if err := testPool.QueryRow(context.Background(),
			"SELECT count(*) FROM ports WHERE network_id = $1 AND name = 'spec039-mac-bad'", network).Scan(&n); err != nil || n != 0 {
			t.Errorf("%d refused port(s) stored (%v); want none", n, err)
		}
	})

	// neutron_lib's AttributeInfo.convert_values converts before it validates, so the refusal quotes the
	// converted value whenever netaddr parses it.
	t.Run("a refusal quotes the value as converted", func(t *testing.T) {
		code, body := doJSONReq(r, http.MethodPost, "/v2.0/ports",
			`{"port":{"network_id":"`+network+`","name":"spec039-mac-bad","mac_address":"FF-FF-FF-FF-FF-FF"}}`, hdr)
		want := "Invalid input for mac_address. Reason: 'ff:ff:ff:ff:ff:ff' is not a valid MAC address."
		if code != http.StatusBadRequest || neutronErrorMessage(t, body) != want {
			t.Errorf("create with mac_address FF-FF-FF-FF-FF-FF: %d %s; want 400 %q", code, body, want)
		}
	})

	// The list filter's value is converted as the attribute's (api_common.get_filters: convert_to), so
	// any form netaddr parses finds the stored xx:xx:xx:xx:xx:xx; one it does not stays as given.
	t.Run("the list filter converts its value", func(t *testing.T) {
		id := port(t, mac(20), "", "")
		for _, value := range []string{"FA:16:3E:39:4D:14", "fa16.3e39.4d14", "fa-16-3e-39-4d-14"} {
			code, body := doReq(r, http.MethodGet, "/v2.0/ports?mac_address="+value, hdr)
			if code != http.StatusOK || !strings.Contains(body, id) {
				t.Errorf("list ?mac_address=%s: %d %s; want 200 holding %s", value, code, body, id)
			}
		}
		if code, body := doReq(r, http.MethodGet, "/v2.0/ports?mac_address=not-a-mac", hdr); code != http.StatusOK || strings.Contains(body, id) {
			t.Errorf("list ?mac_address=not-a-mac: %d %s; want 200 without %s", code, body, id)
		}
	})

	t.Run("update refuses a value that is not a usable MAC", func(t *testing.T) {
		id := port(t, mac(2), "", "")
		code, body := doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"ff:ff:ff:ff:ff:ff"}}`, hdr)
		want := "Invalid input for mac_address. Reason: 'ff:ff:ff:ff:ff:ff' is not a valid MAC address."
		if code != http.StatusBadRequest || neutronErrorMessage(t, body) != want {
			t.Errorf("update to broadcast: %d %s; want 400 %q", code, body, want)
		}
	})

	t.Run("create and update take netaddr's other forms, stored as xx:xx:xx:xx:xx:xx", func(t *testing.T) {
		code, body := doJSONReq(r, http.MethodPost, "/v2.0/ports",
			`{"port":{"network_id":"`+network+`","name":"spec039-mac-short","mac_address":"fa:16:3e:39:4d:e"}}`, hdr)
		if code != http.StatusCreated || !strings.Contains(body, `"mac_address":"fa:16:3e:39:4d:0e"`) {
			t.Errorf("create with mac_address fa:16:3e:39:4d:e: %d %s; want 201 with fa:16:3e:39:4d:0e", code, body)
		}
		id := port(t, mac(16), "", "")
		code, body = doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"FA163E:394D0F"}}`, hdr)
		if code != http.StatusOK || storedMAC(t, id) != "fa:16:3e:39:4d:0f" {
			t.Errorf("update to FA163E:394D0F: %d %s; stored %s, want fa:16:3e:39:4d:0f", code, body, storedMAC(t, id))
		}
	})

	t.Run("create refuses a fixed_ips entry naming neither subnet nor address", func(t *testing.T) {
		code, body := doJSONReq(r, http.MethodPost, "/v2.0/ports",
			`{"port":{"network_id":"`+network+`","name":"spec039-mac-bad","fixed_ips":[{}]}}`, hdr)
		want := invalidInput("each of fixed_ips names a subnet_id, an ip_address or both").Message
		if code != http.StatusBadRequest || neutronErrorMessage(t, body) != want {
			t.Errorf("create with an empty fixed_ips entry: %d %s; want 400 %q", code, body, want)
		}
	})

	inUse := fmt.Sprintf("Unable to complete operation for network %s. The mac address %s is in use.", network, mac(1))

	t.Run("create refuses a MAC another port of the network has", func(t *testing.T) {
		code, body := doJSONReq(r, http.MethodPost, "/v2.0/ports",
			`{"port":{"network_id":"`+network+`","mac_address":"`+mac(1)+`"}}`, hdr)
		if code != http.StatusConflict {
			t.Fatalf("create with a used MAC: %d %s; want 409", code, body)
		}
		assertNeutronError(t, body, "MacAddressInUse", inUse)
	})

	t.Run("update refuses a MAC another port of the network has", func(t *testing.T) {
		id := port(t, mac(3), "", "")
		code, body := doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"`+mac(1)+`"}}`, hdr)
		if code != http.StatusConflict {
			t.Fatalf("update to a used MAC: %d %s; want 409", code, body)
		}
		assertNeutronError(t, body, "MacAddressInUse", inUse)
		if got := storedMAC(t, id); got != mac(3) {
			t.Errorf("stored MAC %s; want %s unchanged", got, mac(3))
		}
	})

	t.Run("update refuses a bound port before checking the MAC is free", func(t *testing.T) {
		id := port(t, mac(4), svc.nodes.Name, "")
		code, body := doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"`+mac(1)+`"}}`, hdr)
		if code != http.StatusConflict {
			t.Fatalf("update of a bound port's MAC: %d %s; want 409", code, body)
		}
		assertNeutronError(t, body, "PortBound", fmt.Sprintf(
			"Unable to complete operation on port %s, port is already bound, port type: bridge, old_mac %s, new_mac %s.",
			id, mac(4), mac(1)))
	})

	t.Run("update refuses a network:* port", func(t *testing.T) {
		id := port(t, mac(5), "", ownerDHCP)
		code, body := doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"`+mac(6)+`"}}`, hdr)
		if code != http.StatusConflict {
			t.Fatalf("update of a DHCP port's MAC: %d %s; want 409", code, body)
		}
		assertNeutronError(t, body, "UnsupportedPortDeviceOwner", fmt.Sprintf(
			"Operation mac address update is not supported for device_owner %s on port %s.", ownerDHCP, id))
	})

	t.Run("a MAC change moves the port's forwarding row", func(t *testing.T) {
		id := port(t, mac(7), "", "")
		mustExec(t, `INSERT INTO vxlan_fdb_entries (network_id, mac_address, vtep_ip, port_id) VALUES ($1, $2, '192.0.2.39', $3)`,
			network, mac(7), id)
		code, body := doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"`+mac(8)+`"}}`, hdr)
		if code != http.StatusOK {
			t.Fatalf("update to a free MAC: %d %s; want 200", code, body)
		}
		if got := storedMAC(t, id); got != mac(8) {
			t.Errorf("stored MAC %s; want %s", got, mac(8))
		}
		var old int
		if err := testPool.QueryRow(context.Background(),
			"SELECT count(*) FROM vxlan_fdb_entries WHERE port_id = $1", id).Scan(&old); err != nil || old != 0 {
			t.Errorf("%d forwarding row(s) left at the old MAC (%v); want none", old, err)
		}
		if i := slices.Index(fdb.ports, id); i < 0 || fdb.macs[i] != mac(8) {
			t.Errorf("forwarding rows written %v %v; want port %s at %s", fdb.ports, fdb.macs, id, mac(8))
		}
	})

	// A port with an address on a DHCP subnet: its network's DHCP serves the MAC, so a change converges
	// it, and one that cannot be converged is put back, its forwarding row with it.
	dhcpPort := func(t *testing.T, mac string) (string, *fakeDHCP) {
		t.Helper()
		dhcpNet := seedNetwork(t, "spec039-mac-dhcp-"+uuid.NewString()[:6])
		t.Cleanup(func() { mustExec(t, "DELETE FROM ports WHERE network_id = $1", dhcpNet) })
		subnet := seedDHCPSubnet(t, dhcpNet, "spec039-mac-dhcp", "10.39.251.0/24")
		id := uuid.NewString()
		mustExec(t, `INSERT INTO ports (id, name, network_id, project_id, mac_address, status, fixed_ips)
			VALUES ($1, 'spec039-mac-dhcp', $2, $3, $4, 'DOWN', $5::jsonb)`,
			id, dhcpNet, seededProjectID, mac, `[{"subnet_id":"`+subnet+`","ip_address":"10.39.251.9"}]`)
		return id, holdDHCP(t, svc, dhcpNet)
	}

	t.Run("a MAC change converges the network's DHCP", func(t *testing.T) {
		id, dhcp := dhcpPort(t, mac(9))
		calls := len(dhcp.recorded())
		if code, body := doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"`+mac(10)+`"}}`, hdr); code != http.StatusOK {
			t.Fatalf("update: %d %s; want 200", code, body)
		}
		if len(dhcp.recorded()) == calls {
			t.Error("the network's DHCP was not converged after the MAC change")
		}
	})

	t.Run("a MAC change the DHCP cannot take is put back", func(t *testing.T) {
		id, dhcp := dhcpPort(t, mac(11))
		dhcp.failFirst(1, errors.New("dnsmasq reload failed"))
		if code, body := doJSONReq(r, http.MethodPut, "/v2.0/ports/"+id, `{"port":{"mac_address":"`+mac(12)+`"}}`, hdr); code != http.StatusInternalServerError {
			t.Fatalf("update: %d %s; want 500", code, body)
		}
		if got := storedMAC(t, id); got != mac(11) {
			t.Errorf("stored MAC %s after the failed update; want %s back", got, mac(11))
		}
		if i := slices.Index(fdb.macs, mac(11)); i < 0 || fdb.ports[i] != id {
			t.Errorf("forwarding rows written %v %v; want port %s moved back to %s", fdb.ports, fdb.macs, id, mac(11))
		}
	})
}

// TestParseMACNetaddrFormats: parseMAC takes every EUI-48 string form netaddr 1.3.0 parses
// (netaddr/strategy/eui48.py RE_MAC_FORMATS, behind neutron-lib's validate_mac_address and
// convert_to_sanitized_mac_address) and answers it as xx:xx:xx:xx:xx:xx; anything else, and the all-zeros
// and broadcast MACs, is refused.
func TestParseMACNetaddrFormats(t *testing.T) {
	for in, want := range map[string]string{
		"fa:16:3e:00:0a:0b": "fa:16:3e:00:0a:0b", // UNIX expanded
		"a:b:c:d:e:f":       "0a:0b:0c:0d:0e:0f", // UNIX, one digit a word
		"FA-16-3E-0-A-B":    "fa:16:3e:00:0a:0b", // Windows
		"fa16:3e00:a0b":     "fa:16:3e:00:0a:0b", // Cisco, by colon
		"fa16-3e00-0a0b":    "fa:16:3e:00:0a:0b", // Cisco, by dash
		"fa16.3e00.a0b":     "fa:16:3e:00:0a:0b", // Cisco, by dot
		"fa163e-000a0b":     "fa:16:3e:00:0a:0b", // PostgreSQL, by dash
		"aabbcc:ddeeff":     "aa:bb:cc:dd:ee:ff", // PostgreSQL, by colon
		"fa163e:0a0b0":      "fa:16:3e:00:a0:b0", // PostgreSQL, five digits
		"fa163e000a0b":      "fa:16:3e:00:0a:0b", // bare
		"a163e000a0b":       "0a:16:3e:00:0a:0b", // bare, eleven digits
	} {
		if got, refusal := parseMAC(in); refusal != nil || got != want {
			t.Errorf("parseMAC(%q) = %q, %v; want %q", in, got, refusal, want)
		}
	}
	for _, in := range []string{
		"", "fa:16:3e:zz:00:01", "fa:16:3e:00:00:00:00:01", "fa:16:3e:00:0a", "fa:16-3e:00:0a:0b", "fa:16:3e:00:0a:0b ",
		"fa:16:3e:00:0a:0b\n", "fa163e:a0b0", "fa163e000a0b1", "0:0:0:0:0:0", "FF-FF-FF-FF-FF-FF", "ffff.ffff.ffff",
		"0123:4567:89ab:cdef", "fa16.3e00:0a0b",
	} {
		if got, refusal := parseMAC(in); refusal == nil {
			t.Errorf("parseMAC(%q) = %q; want refused", in, got)
		}
	}
}
