package shyake

import "slices"

type errorCode struct {
	code   string
	status int
}

// errorCodes is the table of SPEC.md §9.2, in its order.
var errorCodes = []errorCode{
	{"bad_request", 400},
	{"malformed_object", 400},
	{"address_invalid", 400},
	{"auth_failed", 401},
	{"time_out_of_window", 401},
	{"pow_invalid", 403},
	{"registration_closed", 403},
	{"invite_required", 403},
	{"invite_invalid", 403},
	{"federation_refused", 403},
	{"blocked", 403},
	{"not_a_party", 403},
	{"account_not_found", 404},
	{"mail_not_found", 404},
	{"address_taken", 409},
	{"account_destroyed", 410},
	{"burned", 410},
	{"envelope_too_large", 413},
	{"wrong_host", 421},
	{"rate_limited", 429},
	{"internal_error", 500},
	{"relay_unreachable", 502},
	{"identity_unavailable", 502},
	{"mailbox_full", 507},
}

// IsErrorCode reports whether code is an error code of SPEC.md §9.2.
func IsErrorCode(code string) bool {
	_, ok := ErrorStatus(code)
	return ok
}

// ErrorStatus returns the HTTP status of an error code of SPEC.md §9.2, and
// false for any other code.
func ErrorStatus(code string) (int, bool) {
	i := slices.IndexFunc(errorCodes, func(e errorCode) bool { return e.code == code })
	if i < 0 {
		return 0, false
	}
	return errorCodes[i].status, true
}

// ErrorCodes returns the error codes of SPEC.md §9.2, in the order of its
// table.
func ErrorCodes() []string {
	out := make([]string, len(errorCodes))
	for i, e := range errorCodes {
		out[i] = e.code
	}
	return out
}
