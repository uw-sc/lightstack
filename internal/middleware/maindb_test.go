package middleware

import (
	"os"
	"testing"

	"github.com/cobaltcore-dev/lightstack/internal/database"
	"github.com/cobaltcore-dev/lightstack/internal/database/dbtest"
)

// testDBAvailable is true when LIGHTSTACK_TEST_DB_URL is set and migrated; DB-backed tests skip
// otherwise. Mirrors internal/common/maindb_test.go.
var testDBAvailable bool

// testPool is this package's test pool, opened by TestMain when LIGHTSTACK_TEST_DB_URL is set.
var testPool database.DB

func TestMain(m *testing.M) {
	testPool, testDBAvailable = dbtest.Open("../../migrations")
	code := m.Run()
	dbtest.Close(testPool)
	os.Exit(code)
}

func requireDB(t *testing.T) {
	t.Helper()
	if !testDBAvailable {
		t.Skip("set LIGHTSTACK_TEST_DB_URL to run DB-backed middleware tests")
	}
}
