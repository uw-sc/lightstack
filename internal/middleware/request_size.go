package middleware

import (
	"bytes"
	"fmt"
	"io"

	"github.com/cobaltcore-dev/lightstack/internal/common"
	"github.com/gin-gonic/gin"
)

// MaxRequestBodySize is oslo.middleware's max_request_body_size default, the limit upstream Compute,
// Block Storage and Identity put on every request body.
const MaxRequestBodySize = 114688

// oslo's sizelimit filter (oslo_middleware/sizelimit.py) has two halves, and so has its counterpart
// here. Compute's and Block Storage's paste pipelines and Identity's middleware list
// (keystone/server/flask/core.py) run it ahead of authentication, where it refuses a Content-Length
// over the limit at once: ContentLengthLimitMiddleware. A body without one it only wraps in a
// LimitingReader, which refuses it when the service reads it, after authentication:
// RequestBodyLimitMiddleware, registered right after the authentication step.

// ContentLengthLimitMiddleware refuses a request whose Content-Length is over the limit before its
// body is read, with upstream's message as it reaches clients (its %s is never filled in).
func ContentLengthLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.ContentLength > MaxRequestBodySize {
			tooLarge(c, "Request is too large. Larger than max_request_body_size (%s).")
		}
	}
}

// RequestBodyLimitMiddleware refuses a body without a Content-Length once more than the limit
// arrives. A body within the limit is read whole and handed on, so nothing behind it reads more.
func RequestBodyLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Body == nil {
			return
		}
		body, err := io.ReadAll(io.LimitReader(c.Request.Body, MaxRequestBodySize+1))
		if err == nil && len(body) > MaxRequestBodySize {
			tooLarge(c, fmt.Sprintf("Request is too large. Larger than %d.", MaxRequestBodySize))
			return
		}
		// What was read goes back in front of the rest, so a read error still reaches the handler.
		c.Request.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), c.Request.Body))
	}
}

func tooLarge(c *gin.Context, message string) {
	common.SendError(c, common.NewRequestEntityTooLargeError(message))
	c.Abort()
}
