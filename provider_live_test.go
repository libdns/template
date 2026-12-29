package openprovider

import (
	"os"
	"strconv"
	"testing"
	"time"
)

// TestProviderLive exercises named and wildcard record management in a dedicated test zone.
//
// Set OPENPROVIDER_USERNAME, OPENPROVIDER_PASSWORD, and OPENPROVIDER_TEST_ZONE before
// running it.
//
// Use a disposable zone. The test writes real records under a unique label.
func TestProviderLive(t *testing.T) {
	username := os.Getenv("OPENPROVIDER_USERNAME")
	password := os.Getenv("OPENPROVIDER_PASSWORD")
	zone := os.Getenv("OPENPROVIDER_TEST_ZONE")
	if username == "" || password == "" || zone == "" {
		t.Skip("set OPENPROVIDER_USERNAME, OPENPROVIDER_PASSWORD, and OPENPROVIDER_TEST_ZONE to run the live provider test")
	}

	provider := &Provider{
		Username: username,
		Password: password,
		IP:       os.Getenv("OPENPROVIDER_IP"),
		APIURL:   os.Getenv("OPENPROVIDER_API_URL"),
	}

	prefix := "libdns-openprovider-test-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	exerciseRecordLifecycle(t, provider, zone, prefix)
}
