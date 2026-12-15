package auth

import (
	"testing"
	"time"
)

// pythonInteropFixture is pasted into libs/warden_common/tests/test_service_token.py.
// If this test fails, Mint changed: regenerate the fixture in both places.
const pythonInteropFixture = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJhcGkiLCJzdWIiOiJhcGkiLCJhdWQiOlsiZmlyZXdhbGwiXSwiZXhwIjoxNzk3MjA2NDYwLCJpYXQiOjE3OTcyMDY0MDB9.WgX4O3O5yzWONypQU3EmJnVjMb81o0hJBXdJ8BkyCjI"

func TestPrintFixture(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	got, err := Mint([]byte("test-secret"), "api", "firewall", now)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(got)
	if got != pythonInteropFixture {
		t.Fatalf("fixture drifted:\n got %s\nwant %s", got, pythonInteropFixture)
	}
}
