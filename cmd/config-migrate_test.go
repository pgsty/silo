// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"reflect"
	"strings"
	"testing"

	"github.com/minio/minio/internal/config"
	xldap "github.com/minio/minio/internal/config/identity/ldap"
	"github.com/minio/minio/internal/config/identity/openid"
	"github.com/minio/minio/internal/config/notify"
	"github.com/minio/minio/internal/event/target"
)

func installLegacyConfigFile(t *testing.T, configure func(*serverConfigV33)) (string, []byte) {
	t.Helper()

	cfg := &serverConfigV33{
		Version: "33",
		Notify:  notify.NewConfig(),
	}
	configure(cfg)

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}

	oldConfigDir := globalConfigDir
	globalConfigDir = &ConfigDir{path: t.TempDir()}
	t.Cleanup(func() { globalConfigDir = oldConfigDir })

	configFile := getConfigFile()
	if err = os.WriteFile(configFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return configFile, data
}

func assertLegacyMigrationError(t *testing.T, err error, subsystem, name, key, secret string) {
	t.Helper()
	var targetErr *notify.LegacyDatabaseTargetError
	if !errors.As(err, &targetErr) {
		t.Fatalf("error = %v, want *notify.LegacyDatabaseTargetError", err)
	}
	msg := err.Error()
	for _, want := range []string{subsystem + config.SubSystemSeparator + name, key} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not contain %q", msg, want)
		}
	}
	if strings.Contains(msg, secret) {
		t.Errorf("migration error leaks database password %q: %s", secret, msg)
	}
}

func TestReadConfigWithoutMigrateRejectsLegacyDatabaseTargets(t *testing.T) {
	tests := []struct {
		name      string
		subsystem string
		key       string
		secret    string
		configure func(*serverConfigV33)
	}{
		{
			name:      "postgres",
			subsystem: config.NotifyPostgresSubSys,
			key:       target.PostgresConnectionString,
			secret:    "postgres-migration-secret",
			configure: func(cfg *serverConfigV33) {
				cfg.Notify.PostgreSQL["archive"] = target.PostgreSQLArgs{
					Enable:   true,
					Port:     "5432",
					Username: "legacy-user",
					Password: "postgres-migration-secret",
					Database: "events",
				}
			},
		},
		{
			name:      "mysql",
			subsystem: config.NotifyMySQLSubSys,
			key:       target.MySQLDSNString,
			secret:    "mysql-migration-secret",
			configure: func(cfg *serverConfigV33) {
				cfg.Notify.MySQL["archive"] = target.MySQLArgs{
					Enable:   true,
					Port:     "3306",
					User:     "legacy-user",
					Password: "mysql-migration-secret",
					Database: "events",
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configFile, original := installLegacyConfigFile(t, test.configure)
			got, err := readConfigWithoutMigrate(t.Context(), nil)
			if got != nil {
				t.Fatalf("config = %v, want nil on failed migration", got)
			}
			assertLegacyMigrationError(t, err, test.subsystem, "archive", test.key, test.secret)

			after, readErr := os.ReadFile(configFile)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !bytes.Equal(after, original) {
				t.Fatal("failed migration rewrote the legacy source config")
			}
			if _, statErr := os.Stat(configFile + ".old"); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("failed migration created a backup/persistence artifact: %v", statErr)
			}
		})
	}
}

func TestReadConfigWithoutMigrateMigratesCanonicalDatabaseTargets(t *testing.T) {
	const (
		postgresConnection   = "host=postgres.example port=5432 dbname=events user=app password=secret sslmode=disable"
		mysqlDSN             = "app:secret@tcp(mysql.example:3306)/events?parseTime=true"
		discardedLegacyValue = "discarded-legacy-value"
	)
	installLegacyConfigFile(t, func(cfg *serverConfigV33) {
		cfg.Notify.PostgreSQL["archive"] = target.PostgreSQLArgs{
			Enable:           true,
			Format:           "namespace",
			ConnectionString: postgresConnection,
			Table:            "events",
			Port:             discardedLegacyValue,
			Username:         discardedLegacyValue,
			Password:         discardedLegacyValue,
			Database:         discardedLegacyValue,
		}
		cfg.Notify.MySQL["archive"] = target.MySQLArgs{
			Enable:   true,
			Format:   "namespace",
			DSN:      mysqlDSN,
			Table:    "events",
			Port:     discardedLegacyValue,
			User:     discardedLegacyValue,
			Password: discardedLegacyValue,
			Database: discardedLegacyValue,
		}
	})

	got, err := readConfigWithoutMigrate(t.Context(), nil)
	if err != nil {
		t.Fatalf("readConfigWithoutMigrate: %v", err)
	}
	tests := []struct {
		subsystem string
		key       string
		want      string
		discarded string
	}{
		{config.NotifyPostgresSubSys, target.PostgresConnectionString, postgresConnection, discardedLegacyValue},
		{config.NotifyMySQLSubSys, target.MySQLDSNString, mysqlDSN, discardedLegacyValue},
	}
	for _, test := range tests {
		kvs := got[test.subsystem]["archive"]
		if value := kvs.Get(test.key); value != test.want {
			t.Errorf("%s %s = %q, want %q", test.subsystem, test.key, value, test.want)
		}
		if err := config.CheckValidKeys(test.subsystem+config.SubSystemSeparator+"archive", kvs, notify.DefaultNotificationKVS[test.subsystem]); err != nil {
			t.Errorf("migrated %s target failed key validation: %v", test.subsystem, err)
		}
		for _, key := range []string{"host", "port", "username", "password", "database"} {
			if _, ok := kvs.Lookup(key); ok {
				t.Errorf("migrated %s target contains legacy key %q", test.subsystem, key)
			}
		}
		for _, kv := range kvs {
			if strings.Contains(kv.Value, test.discarded) {
				t.Errorf("migrated %s target contains discarded legacy value in %q", test.subsystem, kv.Key)
			}
		}
	}

	postgresTargets, err := notify.GetNotifyPostgres(got[config.NotifyPostgresSubSys])
	if err != nil {
		t.Fatalf("GetNotifyPostgres: %v", err)
	}
	if value := postgresTargets["archive"].ConnectionString; value != postgresConnection {
		t.Errorf("Postgres connection string = %q, want %q", value, postgresConnection)
	}
	mysqlTargets, err := notify.GetNotifyMySQL(got[config.NotifyMySQLSubSys])
	if err != nil {
		t.Fatalf("GetNotifyMySQL: %v", err)
	}
	if value := mysqlTargets["archive"].DSN; value != mysqlDSN {
		t.Errorf("MySQL DSN = %q, want %q", value, mysqlDSN)
	}
}

func TestInitConfigSubsystemReturnsLegacyDatabaseTargetError(t *testing.T) {
	obj, fsDir, err := prepareFS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = obj.Shutdown(context.Background())
		_ = os.RemoveAll(fsDir)
	})

	const secret = "startup-migration-secret"
	installLegacyConfigFile(t, func(cfg *serverConfigV33) {
		cfg.Notify.PostgreSQL["archive"] = target.PostgreSQLArgs{
			Enable:   true,
			Port:     "5432",
			Username: "legacy-user",
			Password: secret,
			Database: "events",
		}
	})

	globalServerConfigMu.RLock()
	var before config.Config
	if globalServerConfig != nil {
		before = globalServerConfig.Clone()
	}
	globalServerConfigMu.RUnlock()

	err = initConfigSubsystem(t.Context(), obj)
	assertLegacyMigrationError(t, err, config.NotifyPostgresSubSys, "archive", target.PostgresConnectionString, secret)
	if configRetriableErrors(err) {
		t.Fatal("legacy database migration error must be startup-fatal, not retriable")
	}
	if !fatalServerConfigError(err) {
		t.Fatal("legacy database migration error must abort server startup")
	}

	globalServerConfigMu.RLock()
	var after config.Config
	if globalServerConfig != nil {
		after = globalServerConfig.Clone()
	}
	globalServerConfigMu.RUnlock()
	if !reflect.DeepEqual(after, before) {
		t.Fatal("failed migration activated a partial server configuration")
	}
}

func newServerConfigTestStore(t *testing.T) ObjectLayer {
	t.Helper()
	// prepareFS loads the single-drive defaults into the global storage class.
	setTestStandardParity(t, 0)
	obj, dir, err := prepareFS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	oldDir := globalConfigDir
	globalConfigDir = &ConfigDir{path: t.TempDir()}
	t.Cleanup(func() {
		globalConfigDir = oldDir
		_ = obj.Shutdown(context.Background())
		_ = os.RemoveAll(dir)
	})
	return obj
}

func TestServerConfigOpenIDMigration(t *testing.T) {
	ctx := t.Context()
	obj := newServerConfigTestStore(t)
	file := path.Join(minioConfigPrefix, minioConfigFile)
	encode := func(cfg config.Config) []byte {
		t.Helper()
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	check := func(name string, before, want []byte) {
		t.Run(name, func(t *testing.T) {
			if err := saveConfig(ctx, obj, file, before); err != nil {
				t.Fatal(err)
			}
			for i := range 2 {
				wrote := false
				store := &hookBeforeWrite{ObjectLayer: obj, key: file, before: func() { wrote = true }}
				if _, err := readConfigWithoutMigrate(ctx, store); err != nil {
					t.Fatal(err)
				}
				if wrote != (i == 0 && !bytes.Equal(before, want)) {
					t.Fatalf("load %d: unexpected write status %t", i, wrote)
				}
				got, err := readConfig(ctx, obj, file)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("load %d: got %s, want %s, err %v", i, got, want, err)
				}
			}
		})
	}

	const subSys = config.IdentityOpenIDSubSys
	for _, key := range []string{openid.UserIDClaim, openid.UserReadableClaim} {
		check(key, encode(config.Config{subSys: {"named": {{Key: key}}}}),
			encode(config.Config{subSys: {"named": {}}}))
	}
	disk := config.Config{
		subSys: {
			config.Default: {{Key: openid.UserIDClaim}, {Key: openid.UserReadableClaim}},
			"named":        {{Key: openid.UserIDClaim}, {Key: openid.UserReadableClaim, Value: "name"}},
			"duplicate":    {{Key: openid.UserIDClaim}, {Key: openid.UserIDClaim, Value: "uid"}},
		},
		"other": {config.Default: {{Key: openid.UserIDClaim}}},
	}
	before := encode(disk)
	disk[subSys][config.Default] = config.KVS{}
	disk[subSys]["named"] = disk[subSys]["named"][1:]
	check("OpenID only", before, encode(disk))
	noncanonical := append(bytes.Clone(before), '\n')
	check("noncanonical JSON", noncanonical, noncanonical)

	disk[subSys]["named"] = append(disk[subSys]["named"], config.KV{Key: openid.UserIDClaim})
	disk[subSys][config.Default] = config.KVS{{Key: openid.UserIDClaim}, {Key: openid.UserIDClaim, Value: "uid"}}
	ambiguous := encode(disk)
	check("duplicate default claim", ambiguous, ambiguous)
	disk[subSys][config.Default] = config.KVS{}
	disk[config.IdentityLDAPSubSys] = map[string]config.KVS{config.Default: {{Key: xldap.STSTrustedProxies}}}
	disk[ldapProxyStorage] = map[string]config.KVS{config.Default: {{Key: xldap.STSTrustedProxies, Value: "192.0.2.7/32"}}}
	conflict := encode(disk)
	check("LDAP conflict", conflict, conflict)
}

func TestServerConfigLDAPProxyMigration(t *testing.T) {
	ctx := t.Context()
	obj := newServerConfigTestStore(t)

	// Simulate the previous writer, including a subsystem not registered
	// in this binary. Migration must not save the merged runtime config.
	file := path.Join(minioConfigPrefix, minioConfigFile)
	disk := config.Config{
		config.IdentityLDAPSubSys: {config.Default: {{Key: xldap.STSTrustedProxies}, {Key: config.Comment, Value: "keep"}}},
		"other":                   {config.Default: {{Key: "extra", Value: "keep"}}},
	}
	before, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(ctx, obj, file, before); err != nil {
		t.Fatal(err)
	}
	_, initial, err := readConfigWithMetadata(ctx, obj, file, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := readConfigWithoutMigrate(ctx, obj)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := cfg[config.IdentityLDAPSubSys][config.Default].Lookup(xldap.STSTrustedProxies); !ok || v != "" {
		t.Fatal("missing runtime proxy default")
	}
	disk[config.IdentityLDAPSubSys][config.Default] = disk[config.IdentityLDAPSubSys][config.Default][1:]
	want, err := json.Marshal(disk)
	if err != nil {
		t.Fatal(err)
	}
	got, migrated, err := readConfigWithMetadata(ctx, obj, file, ObjectOptions{})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("unexpected migrated config: %v", err)
	}
	// A second node that read the original data may not overwrite a
	// concurrent write. Restarting must not rewrite an upgraded object.
	if err := migrateServerConfigForLegacyReaders(ctx, obj, before, initial); !isErrPreconditionFailed(err) {
		t.Fatalf("stale migration was not rejected: %v", err)
	}
	if _, err := readConfigWithoutMigrate(ctx, obj); err != nil {
		t.Fatal(err)
	}
	_, after, err := readConfigWithMetadata(ctx, obj, file, ObjectOptions{})
	if err != nil || !after.ModTime.Equal(migrated.ModTime) || after.ETag != migrated.ETag {
		t.Fatalf("repeated migration changed config: %v", err)
	}

	// A development build stored explicit trust outside the LDAP subsystem.
	// Move it back exactly once, so a released SILO can also read the list.
	const allowed = "192.0.2.7/32"
	old := config.Config{
		config.IdentityLDAPSubSys:   {config.Default: {{Key: config.Comment, Value: "keep"}}},
		ldapProxyStorage:            {config.Default: {{Key: xldap.STSTrustedProxies, Value: allowed}}},
		config.IdentityOpenIDSubSys: {"named": {{Key: openid.UserReadableClaim}}},
	}
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(ctx, obj, file, data); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		cfg, err = readConfigWithoutMigrate(ctx, obj)
		if err != nil || cfg[config.IdentityLDAPSubSys][config.Default].Get(xldap.STSTrustedProxies) != allowed {
			t.Fatalf("explicit proxy migration: %v", err)
		}
		raw, info, err := readConfigWithMetadata(ctx, obj, file, ObjectOptions{})
		var stored config.Config
		if err != nil || json.Unmarshal(raw, &stored) != nil || stored[ldapProxyStorage] != nil ||
			stored[config.IdentityLDAPSubSys][config.Default].Get(xldap.STSTrustedProxies) != allowed {
			t.Fatalf("proxy setting not readable on rollback: %v", err)
		}
		if _, present := stored[config.IdentityOpenIDSubSys]["named"].Lookup(openid.UserReadableClaim); present {
			t.Fatal("proxy migration left an empty OpenID claim for a second rewrite")
		}
		if i > 0 && !info.ModTime.Equal(migrated.ModTime) {
			t.Fatal("restart rewrote the explicit list")
		}
		migrated = info
	}
	// Losing the object between the read and the conditional PUT must
	// neither recreate it nor keep the old trust list active in memory.
	if err := saveConfig(ctx, obj, file, data); err != nil {
		t.Fatal(err)
	}
	racing := &hookBeforeWrite{ObjectLayer: obj, key: file, before: func() {
		if err := deleteConfig(ctx, obj, file); err != nil {
			t.Fatal(err)
		}
	}}
	cfg, err = readConfigWithoutMigrate(ctx, racing)
	if err != nil || cfg[config.IdentityLDAPSubSys][config.Default].Get(xldap.STSTrustedProxies) != "" {
		t.Fatalf("migration applied a deleted allowlist: %v", err)
	}
	if _, err := readConfig(ctx, obj, file); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("migration recreated deleted config: %v", err)
	}
}
