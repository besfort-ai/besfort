package dbtest

import (
	"context"
	"testing"
)

func TestEachSchemaIsItsOwnAndIsRemoved(t *testing.T) {
	pool := Pool(t)
	exists := func(name string) (yes bool) {
		if err := pool.QueryRow(context.Background(), `SELECT EXISTS (SELECT FROM pg_namespace WHERE nspname = $1)`, name).Scan(&yes); err != nil {
			t.Fatal(err)
		}
		return yes
	}
	var first, second string
	t.Run("one test", func(t *testing.T) {
		_, first = Schema(t)
		_, second = Schema(t)
		if first == second || !exists(first) || !exists(second) {
			t.Errorf("schemas %s and %s must be two", first, second)
		}
	})
	if exists(first) || exists(second) {
		t.Error("a schema is still there after its test")
	}
}

// result is a test that only notes how it ended.
type result struct {
	testing.TB
	skipped, failed bool
}

func (r *result) Helper()      {}
func (r *result) Skip(...any)  { r.skipped = true }
func (r *result) Fatal(...any) { r.failed = true }

func TestWithoutADatabase(t *testing.T) {
	for set, fails := range map[string]bool{"": false, "1": true} {
		t.Setenv("BESFORT_TEST_NEEDS_DB", set)
		var r result
		if without(&r); r.failed != fails || r.skipped == fails {
			t.Errorf("BESFORT_TEST_NEEDS_DB=%q: %+v", set, r)
		}
	}
}
