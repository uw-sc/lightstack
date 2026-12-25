package keystone

import (
	"net/http"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// RevokeUserTokens revokes every token the user holds, issued up to the call
// (DELETE /v3/users/{user_id}/tokens, added in Hibiscus; SPEC-037 US3). Upstream's order:
// the route's rule (identity:revoke_tokens_for_user, self or admin) first — a non-admin gets 403
// whether the user exists or not — then the user's existence, then one user event every node reads
// on its next validation. Tokens issued after the call stay valid; the caller's own is covered when
// it names itself.
func (svc *Service) RevokeUserTokens(c *gin.Context) {
	userID := c.Param("id")
	if denyIfMalformedID(c, "user", userID) || svc.rowExistsOr404(c, userExistsQuery, "user", userID) {
		return
	}
	if err := svc.authService.revoke(c.Request.Context(), revocationEvent{UserID: userID}); err != nil {
		common.SendError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
