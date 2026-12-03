package hostinger

import (
	"os"
	"strconv"
	"testing"

	"github.com/pbergman/provider"
	"github.com/pbergman/provider/test"
)

func TestProvider(t *testing.T) {

	var handler = &Provider{
		ApiToken: os.Getenv("API_TOKEN"),
	}

	if _, ok := os.LookupEnv("DEBUG"); ok {
		if x, ok := strconv.Atoi(os.Getenv("DEBUG")); ok == nil {
			handler.DebugLevel = provider.OutputLevel(x)
		}
	}

	test.RunProviderTests(t, handler, test.TestAll)
}
