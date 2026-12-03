package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func (a *client) send(ctx context.Context, path string, method string, body io.Reader, object any) error {

	request, err := http.NewRequestWithContext(ctx, method, path, body)

	if err != nil {
		return err
	}

	response, err := a.client.Do(request)

	if err != nil {
		return err
	}

	defer response.Body.Close()

	if !strings.HasPrefix(response.Header.Get("content-type"), "application/json") {
		return fmt.Errorf("unexpected response type: %s", response.Header.Get("content-type"))
	}

	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		if nil != object {
			if err := json.NewDecoder(response.Body).Decode(object); err != nil {
				return err
			}
		}
	} else {
		var message ErrorResponse

		if err := json.NewDecoder(response.Body).Decode(&message); err != nil {
			return err
		}

		message.Code = response.StatusCode

		return message
	}

	return nil
}
