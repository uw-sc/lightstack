package keystone

import "github.com/cobaltcore-dev/lightstack/internal/database"

// PoolForTests is this package's test pool, for the external tests (package keystone_test) that
// build the other services beside Identity; nil without LIGHTSTACK_TEST_DB_URL.
func PoolForTests() database.DB { return testPool }
