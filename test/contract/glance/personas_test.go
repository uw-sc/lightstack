package glance_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	contract "github.com/cobaltcore-dev/lightstack/test/contract"
	"github.com/google/uuid"
	"github.com/gophercloud/gophercloud"
	"github.com/gophercloud/gophercloud/openstack/imageservice/v2/imagedata"
	"github.com/gophercloud/gophercloud/openstack/imageservice/v2/images"
	"github.com/gophercloud/gophercloud/openstack/imageservice/v2/members"
	"github.com/gophercloud/gophercloud/openstack/imageservice/v2/tasks"
	"github.com/stretchr/testify/require"
)

// SPEC-039 FR-019, US3, US4a: per Image family one read and one write as a reader-only, a member-only
// and a manager-only user of the project that owns the images, and the administrator's override. The
// verdicts are contracts/image-policy.md's, the same under both releases: a reader reads and writes
// nothing, and is refused the image download (download_image is member@visible); a member does both;
// administrator-only rules refuse all three. Image has no rule of the manager's own, so the manager
// passes what the member passes, through the role chain, and nothing more.

// statusError is a raw request's refusal, for the calls gophercloud v1 has no function for.
type statusError struct {
	status int
	body   string
}

func (e statusError) Error() string { return fmt.Sprintf("%d %s", e.status, e.body) }

// call sends a raw request as client and turns an error status into a statusError.
func call(t *testing.T, client *gophercloud.ServiceClient, method, url, body string) error {
	t.Helper()
	header := map[string]string{}
	if body != "" {
		header["Content-Type"] = "application/json"
	}
	resp, data := send(t, client, method, url, strings.NewReader(body), header)
	if resp.StatusCode >= http.StatusBadRequest {
		return statusError{resp.StatusCode, data}
	}
	return nil
}

// refusedWith reports whether err is Image's policy refusal naming rule (403, "You are not authorized
// to complete <rule> action.", glance/common/exception.py:108-109).
func refusedWith(err error, rule string) bool {
	want := "You are not authorized to complete " + rule + " action."
	var e gophercloud.ErrDefault403
	if errors.As(err, &e) {
		return strings.Contains(string(e.Body), want)
	}
	var s statusError
	return errors.As(err, &s) && s.status == http.StatusForbidden && strings.Contains(s.body, want)
}

func TestGlancePersonas_Contract(t *testing.T) {
	skipIfLightstackNotRunning(t)
	admin := contract.SetupImageV2Client(t)
	reader := contract.CallerClients(t, "reader")
	member := contract.CallerClients(t, "member")
	manager := contract.CallerClients(t, "manager")

	// Images of the callers' project, made by the administrator of it: an active one for the reads,
	// and a shared one for the members.
	active := newActiveImage(t, admin, "persona-active-"+uuid.NewString()[:8])
	sharedImage, err := images.Create(admin, images.CreateOpts{
		Name: "persona-shared-" + uuid.NewString()[:8], ContainerFormat: "bare", DiskFormat: "raw", Visibility: sharedVisibility(),
	}).Extract()
	require.NoError(t, err)
	t.Cleanup(func() { images.Delete(admin, sharedImage.ID) })

	steps := []contract.PersonaStep[*gophercloud.ServiceClient]{
		{Family: "images", Rule: "get_images", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := images.List(c, images.ListOpts{}).AllPages()
			return err
		}},
		{Family: "images", Rule: "add_image", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			img, err := images.Create(c, images.CreateOpts{Name: "persona-" + uuid.NewString()[:8], ContainerFormat: "bare", DiskFormat: "raw"}).Extract()
			if err == nil {
				t.Cleanup(func() { images.Delete(admin, img.ID) })
			}
			return err
		}},
		{Family: "image data", Rule: "download_image", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			return imagedata.Download(c, active.ID).Err
		}},
		{Family: "image data", Rule: "upload_image", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			queued := newImage(t, admin, "persona-queued-"+uuid.NewString()[:8])
			return imagedata.Upload(c, queued.ID, strings.NewReader("persona-bytes")).ExtractErr()
		}},
		{Family: "tags", Rule: "get_image", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := images.Get(c, active.ID).Extract()
			return err
		}},
		{Family: "tags", Rule: "modify_image", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			return call(t, c, http.MethodPut, c.ServiceURL("images", active.ID, "tags", "persona"), "")
		}},
		{Family: "members", Rule: "get_members", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			_, err := members.List(c, sharedImage.ID).AllPages()
			return err
		}},
		{Family: "members", Rule: "add_member", Needs: "member", Call: func(c *gophercloud.ServiceClient) error {
			_, err := members.Create(c, sharedImage.ID, uuid.NewString()).Extract()
			return err
		}},
		{Family: "metadefs", Rule: "get_metadef_namespaces", Needs: "reader", Call: func(c *gophercloud.ServiceClient) error {
			return call(t, c, http.MethodGet, c.ServiceURL("metadefs", "namespaces"), "")
		}},
		{Family: "metadefs", Rule: "add_metadef_namespace", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			namespace := "persona-" + uuid.NewString()[:8]
			err := call(t, c, http.MethodPost, c.ServiceURL("metadefs", "namespaces"),
				`{"namespace": "`+namespace+`", "visibility": "private"}`)
			if err == nil {
				t.Cleanup(func() {
					_ = call(t, admin, http.MethodDelete, admin.ServiceURL("metadefs", "namespaces", namespace), "")
				})
			}
			return err
		}},
		{Family: "tasks", Rule: "tasks_api_access", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			_, err := tasks.List(c, tasks.ListOpts{}).AllPages()
			return err
		}},
		{Family: "cache", Rule: "cache_list", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			return call(t, c, http.MethodGet, c.ServiceURL("cache"), "")
		}},
		{Family: "stores", Rule: "stores_info_detail", Needs: "admin", Call: func(c *gophercloud.ServiceClient) error {
			return call(t, c, http.MethodGet, c.ServiceURL("info", "stores", "detail"), "")
		}},
	}
	contract.CheckPersonas(t, steps, contract.Personas[*gophercloud.ServiceClient]{
		Reader: reader.Image, Member: member.Image, Manager: manager.Image,
	}, refusedWith)
}

// TestGlanceAdminOverride_Contract: the administrator hands an image to another project (only an
// administrator may write `owner`), which a member of the administrator's own project then cannot
// see, and still reads, renames and deletes it (every Image rule is "admin or …").
func TestGlanceAdminOverride_Contract(t *testing.T) {
	skipIfLightstackNotRunning(t)
	admin := contract.SetupImageV2Client(t)
	member := contract.CallerClients(t, "member")
	project := contract.NewProject(t)

	// Created by the administrator, so its cleanup can still delete it after the handover.
	image := newImage(t, admin, "persona-handover-"+uuid.NewString()[:8])
	patch := `[{"op": "replace", "path": "/owner", "value": "` + project + `"}]`
	err := call(t, member.Image, http.MethodPatch, member.Image.ServiceURL("images", image.ID), patch)
	var refused statusError
	require.True(t, errors.As(err, &refused) && refused.status == http.StatusForbidden &&
		strings.Contains(refused.body, "Owner can't be updated by non admin."),
		"a member writes the owner: %v", err)
	require.NoError(t, call(t, admin, http.MethodPatch, admin.ServiceURL("images", image.ID), patch),
		"the administrator hands the image to another project")

	_, err = images.Get(member.Image, image.ID).Extract()
	var notFound gophercloud.ErrDefault404
	require.True(t, errors.As(err, &notFound), "a member of the former owner still sees the private image: %v", err)

	_, err = images.Get(admin, image.ID).Extract()
	require.NoError(t, err, "the administrator reads another project's image")
	_, err = images.Update(admin, image.ID, images.UpdateOpts{images.ReplaceImageName{NewName: "persona-renamed"}}).Extract()
	require.NoError(t, err, "the administrator modifies another project's image (modify_image)")
	require.NoError(t, images.Delete(admin, image.ID).ExtractErr(), "the administrator deletes it (delete_image)")
}
