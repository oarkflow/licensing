package main

import (
	"path/filepath"
	"testing"

	"github.com/oarkflow/licensing/pkg/licensing"
)

func TestMultiProcessEnabledEnv(t *testing.T) {
	t.Setenv("LICENSE_SERVER_MULTI_PROCESS", "")
	t.Setenv("LICENSE_SERVER_ALLOW_MULTI_PROCESS", "")
	if multiProcessEnabled() {
		t.Fatal("multi-process enabled by default")
	}
	t.Setenv("LICENSE_SERVER_ALLOW_MULTI_PROCESS", "true")
	if !multiProcessEnabled() {
		t.Fatal("legacy alias not honored")
	}
	t.Setenv("LICENSE_SERVER_ALLOW_MULTI_PROCESS", "")
	t.Setenv("LICENSE_SERVER_MULTI_PROCESS", "true")
	if !multiProcessEnabled() {
		t.Fatal("LICENSE_SERVER_MULTI_PROCESS not honored")
	}
}

func TestValidateMultiProcessStorage(t *testing.T) {
	if err := validateMultiProcessStorage(licensing.NewInMemoryStorage(), "memory"); err == nil {
		t.Fatal("in-memory storage accepted for multi-process")
	}
	sqlite, err := licensing.NewSQLiteStorage(filepath.Join(t.TempDir(), "mp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlite.Close()
	if err := validateMultiProcessStorage(sqlite, "sqlite"); err != nil {
		t.Fatalf("sqlite rejected for multi-process: %v", err)
	}
}
