package dbtest

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/db"
)

func TestOneOrTwoRoles(t *testing.T) {
	dsn, schema := Schema(t)
	app, owner := open(t, dsn, AppRole), open(t, dsn, "")
	two := config.Config{DBAuth: "url", MigrateDatabaseURL: dsn}
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))

	// The app alone cannot make the tables, and the error says what to do.
	if err := db.Prepare(t.Context(), config.Config{}, app, log); err == nil || !strings.Contains(err.Error(), "besfort-server migrate") {
		t.Errorf("without the tables: %v", err)
	}
	// The same when there is no schema that the app's role may use.
	nowhere := open(t, strings.Replace(dsn, "search_path="+schema, "search_path=nowhere", 1), AppRole)
	if err := db.Prepare(t.Context(), config.Config{}, nowhere, log); err == nil || !strings.Contains(err.Error(), "besfort-server migrate") {
		t.Errorf("without a schema: %v", err)
	}
	if err := db.Prepare(t.Context(), two, owner, log); err == nil || !strings.Contains(err.Error(), "use a role of its own") {
		t.Errorf("the owner as the app's role: %v", err)
	}
	if err := db.Prepare(t.Context(), two, app, log); err != nil {
		t.Fatal(err)
	}
	// Whatever the role had before, it keeps only what the app needs.
	if _, err := owner.Exec(t.Context(), `GRANT ALL ON audit_records TO `+AppRole); err != nil {
		t.Fatal(err)
	}
	if err := db.Prepare(t.Context(), two, app, log); err != nil {
		t.Fatal(err)
	}
	var truncate bool
	if err := app.QueryRow(t.Context(), `SELECT has_table_privilege('audit_records', 'TRUNCATE')`).Scan(&truncate); err != nil || truncate {
		t.Errorf("the app may still empty the records: %v", err)
	}
	// A right that everybody has cannot be taken from one role alone. It must not go unnoticed.
	for right, want := range map[string]string{
		"TRUNCATE ON audit_records":   `TRUNCATE" on the table audit_records`,
		"REFERENCES ON audit_records": `REFERENCES" on the table audit_records`,
		"CREATE ON SCHEMA " + schema:  "REVOKE CREATE ON SCHEMA",
	} {
		if _, err := owner.Exec(t.Context(), "GRANT "+right+" TO PUBLIC"); err != nil {
			t.Fatal(err)
		}
		if err := db.Prepare(t.Context(), two, app, log); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("everybody has %s: %v", right, err)
		}
		if _, err := owner.Exec(t.Context(), "REVOKE "+right+" FROM PUBLIC"); err != nil {
			t.Fatal(err)
		}
	}
	// From then on the app starts without the owner's address.
	if err := db.Prepare(t.Context(), config.Config{}, app, log); err != nil {
		t.Error(err)
	}
	const warning = "could switch off the protection"
	if strings.Contains(out.String(), warning) {
		t.Errorf("a warning with two roles: %s", &out)
	}
	if err := db.Prepare(t.Context(), config.Config{}, owner, log); err != nil || strings.Count(out.String(), warning) != 1 {
		t.Errorf("with one role: %v, %s", err, &out)
	}
}
