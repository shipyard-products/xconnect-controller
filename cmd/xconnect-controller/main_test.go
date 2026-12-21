package main

import (
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestHelpers(t *testing.T) {
	if !parseBool("true") || !parseBool("1") || parseBool("false") {
		t.Fatal("parseBool returned unexpected result")
	}
	if got := firstNonEmpty("", "  ", "fallback", "later"); got != "fallback" {
		t.Fatalf("firstNonEmpty = %q, want fallback", got)
	}
}

func TestConfigurePostgresPoolSetsBounds(t *testing.T) {
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatalf("gdb.DB: %v", err)
	}
	defer sqlDB.Close()

	configurePostgresPool(sqlDB)

	if got := sqlDB.Stats().MaxOpenConnections; got != 8 {
		t.Fatalf("expected MaxOpenConnections=8, got %d", got)
	}
	if defaultDBMaxIdleConns != 2 {
		t.Fatalf("expected defaultDBMaxIdleConns=2, got %d", defaultDBMaxIdleConns)
	}
	if defaultDBConnMaxIdleTime != 2*time.Minute {
		t.Fatalf("expected defaultDBConnMaxIdleTime=2m, got %v", defaultDBConnMaxIdleTime)
	}
	if defaultDBConnMaxLifetime != 15*time.Minute {
		t.Fatalf("expected defaultDBConnMaxLifetime=15m, got %v", defaultDBConnMaxLifetime)
	}
}
