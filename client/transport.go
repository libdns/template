package client

import (
	"math"
	"net/http"
	"strconv"
	"time"
)

func RetryAfterDelay(response *http.Response) (time.Duration, string, bool) {

	if response == nil || response.StatusCode != http.StatusTooManyRequests {
		return 0, "", false
	}

	var value = response.Header.Get("retry-after")

	if "" == value {
		return 0, "", false
	}

	// Retry-After: <seconds>
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {

		if seconds < 0 || seconds > math.MaxInt64/int64(time.Second) {
			return 0, "", false
		}

		return time.Duration(seconds) * time.Second, "Retry-After", true
	}

	// Retry-After: <HTTP-date>
	after, err := http.ParseTime(value)

	if err != nil {
		return 0, "", false
	}

	var delay = time.Until(after)

	if delay < 0 {
		delay = 0
	}

	return delay, "Retry-After", true
}
