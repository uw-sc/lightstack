package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestRequestSizeLimit: oslo's sizelimit filter (oslo_middleware/sizelimit.py), its two halves in
// the order the engines run them: a Content-Length over max_request_body_size is refused 413 before
// anything reads the body, and a body without one is refused once more than the limit arrives. A body
// within the limit reaches the handler whole. Where each half sits relative to authentication is
// pinned on the engines (cmd/lightstack TestRequestSizeLimitOnTheEngines).
func TestRequestSizeLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	fits := strings.Repeat("x", MaxRequestBodySize)
	huge := fits + "x"
	for _, tc := range []struct {
		name    string
		body    string
		chunked bool
		code    int
		message string
	}{
		{name: "at the limit", body: fits, code: http.StatusNoContent},
		{name: "at the limit, chunked", body: fits, chunked: true, code: http.StatusNoContent},
		{name: "over it", body: huge, code: http.StatusRequestEntityTooLarge,
			message: "Request is too large. Larger than max_request_body_size (%s)."},
		{name: "over it, chunked", body: huge, chunked: true, code: http.StatusRequestEntityTooLarge,
			message: "Request is too large. Larger than 114688."},
		{name: "no body", code: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			r := gin.New()
			r.Use(ErrorHandlingMiddleware(), ContentLengthLimitMiddleware(), RequestBodyLimitMiddleware())
			r.POST("/x", func(c *gin.Context) {
				b, _ := io.ReadAll(c.Request.Body)
				got = string(b)
				c.Status(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(tc.body))
			if tc.chunked {
				req.ContentLength = -1
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.code {
				t.Fatalf("status %d %s; want %d", w.Code, w.Body, tc.code)
			}
			if tc.message != "" && !strings.Contains(w.Body.String(), `"message":"`+tc.message+`"`) {
				t.Errorf("body %s; want the message %q", w.Body, tc.message)
			}
			if tc.code == http.StatusNoContent && got != tc.body {
				t.Errorf("handler read %d bytes; want the whole body of %d", len(got), len(tc.body))
			}
		})
	}
}
