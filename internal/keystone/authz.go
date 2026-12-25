package keystone

import (
	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Every Identity route carries upstream's rule (policy.go, SPEC-039): checked before the handler,
// or by the handler right after the lookup upstream builds its target from.
//
// Convention (cloud-storage#515, asserted by TestIdentityAuthzPrecedence):
// on a route whose rule comes before the 404, the rule runs BEFORE id
// validation, so a caller without permission gets 403 even for a malformed id.
// Such routes therefore sit on `mgmt` (no uuidParamMiddleware) and validate
// their path ids with denyIfMalformedID below, after the rule.

// denyIfMalformedID writes the Keystone-verbatim 404 and returns true when id
// is not a well-formed UUID. Call it after the rule (see above).
func denyIfMalformedID(c *gin.Context, kind, id string) bool {
	if uuid.Validate(id) != nil {
		common.SendError(c, common.NewIdentityNotFoundError(kind, id))
		return true
	}
	return false
}
