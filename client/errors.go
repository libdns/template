package client

// https://docs.hostinger.com/api-reference/errors

type ErrorResponse struct {
	Message       string              `json:"message"`
	CorrelationId string              `json:"correlation_id"`
	Errors        map[string][]string `json:"errors,omitempty"`
	Code          int                 `json:"-"`
}

func (e ErrorResponse) Error() string {
	return e.Message
}
