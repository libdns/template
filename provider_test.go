package hostinger

import (
	"os"
	"strconv"
	"testing"

	"github.com/pbergman/http-client-utils"
	"github.com/pbergman/libdns-provider/test"
)

func TestProvider(t *testing.T) {

	var handler = &Provider{
		ApiToken: os.Getenv("API_TOKEN"),
	}

	if _, ok := os.LookupEnv("DEBUG"); ok {
		if x, ok := strconv.Atoi(os.Getenv("DEBUG")); ok == nil {
			handler.DebugLevel = clientutils.OutputLevel(x)
		}
	}

	var mode = test.TestAll

	if _, ok := os.LookupEnv("TEST_MODE"); ok {
		if x, ok := strconv.Atoi(os.Getenv("TEST_MODE")); ok == nil {
			mode = test.TestMode(x)
		}
	}

	test.RunProviderTests(t, handler, mode)
}
