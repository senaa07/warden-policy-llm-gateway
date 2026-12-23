// Package httpx holds shared HTTP response helpers.
package httpx

import (
	"encoding/json"
	"net/http"

	"github.com/senaa07/warden/firewall/internal/codes"
)

// ErrorBody is the error shape used by every Warden service.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// ResultCode is the number of a listed reason (docs/result-codes.md).
	ResultCode int `json:"result_code,omitempty"`
}

// WriteJSON writes v as a JSON response with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes {"code": code, "message": msg} with the given status.
func WriteError(w http.ResponseWriter, status int, code, msg string) {
	body := ErrorBody{Code: code, Message: msg}
	if codes.Known(code) {
		body.ResultCode = codes.Of(code)
	}
	WriteJSON(w, status, body)
}
