package yunque

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Error codes returned by the API in the "error" field of a failed response.
const (
	CodeInvalidClient       = "invalid_client"
	CodeInvalidToken        = "invalid_token"
	CodeInvalidGrant        = "invalid_grant"
	CodeInvalidRequest      = "invalid_request"
	CodeInvalidScope        = "invalid_scope"
	CodeInsufficientScope   = "insufficient_scope"
	CodeUnsupportedGrant    = "unsupported_grant_type"
	CodeNotFound            = "not_found"
	CodeServerError         = "server_error"
	CodeInternalServerError = "internal_server_error"
)

// APIError is a non-2xx response from Yunque. Branch on Code; Description is
// meant for humans and may change.
type APIError struct {
	Code        string
	Description string
	HTTPStatus  int
}

func (e *APIError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("yunque: %s: %s (http %d)", e.Code, e.Description, e.HTTPStatus)
	}
	return fmt.Sprintf("yunque: %s (http %d)", e.Code, e.HTTPStatus)
}

// IsCode reports whether err is an *APIError with the given code.
func IsCode(err error, code string) bool {
	var e *APIError
	return errors.As(err, &e) && e.Code == code
}

func parseAPIError(status int, body []byte) *APIError {
	var envelope struct {
		Error            json.RawMessage `json:"error"`
		ErrorDescription string          `json:"error_description"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil && len(envelope.Error) > 0 {
		var code string
		if json.Unmarshal(envelope.Error, &code) == nil {
			return &APIError{Code: code, Description: envelope.ErrorDescription, HTTPStatus: status}
		}
		var obj struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(envelope.Error, &obj) == nil {
			code := "http_error"
			if status == 404 {
				code = CodeNotFound
			}
			return &APIError{Code: code, Description: obj.Message, HTTPStatus: status}
		}
	}
	return &APIError{
		Code:        "unexpected_response",
		Description: strings.TrimSpace(string(body)),
		HTTPStatus:  status,
	}
}
