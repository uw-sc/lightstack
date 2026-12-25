package neutron_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	contract "github.com/cobaltcore-dev/lightstack/test/contract"
	"github.com/gophercloud/gophercloud"
	"github.com/stretchr/testify/require"
)

// SPEC-033 round 2: a member of a project of their own, for the tests that need a caller without the
// administrator role (T080, T103).

// memberNetworkClient creates a project and a user holding the member role in it, and returns a
// Networking client scoped to that project, with the project's id. The user and the project are
// deleted when the test ends.
func memberNetworkClient(t *testing.T) (*gophercloud.ServiceClient, string) {
	t.Helper()
	member := contract.CallerClientsOn(t, contract.NewProject(t), "member")
	return member.Network, member.ProjectID
}

// neutronRaw sends a Networking API request with the client's token and returns the status and the
// NeutronError type of an error body ("" for a success).
func neutronRaw(t *testing.T, client *gophercloud.ServiceClient, method, path, body string) (int, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequest(method, client.ServiceURL(path), reader)
	require.NoError(t, err)
	req.Header.Set("X-Auth-Token", client.TokenID)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		NeutronError struct {
			Type string `json:"type"`
		} `json:"NeutronError"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out.NeutronError.Type
}
