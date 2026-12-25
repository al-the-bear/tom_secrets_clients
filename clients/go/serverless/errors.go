// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

package serverless

import "fmt"

// Error is a failure of a gateway call or a bundle. Kind is the protocol's
// error kind (denied, unavailable, rate_limited, malformed, not_found, ...)
// or one of this package's: "session" (the gateway's session was refused
// by the function's check; Reason says why: format, group, member,
// signature, tls, expired), "transport", and for bundles "format",
// "expired", "kms", "sealed", "missing", "invalid".
type Error struct {
	Kind    string
	Reason  string
	Message string
}

func (e *Error) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("tsm serverless: %s (%s): %s", e.Kind, e.Reason, e.Message)
	}
	return fmt.Sprintf("tsm serverless: %s: %s", e.Kind, e.Message)
}

func errorf(kind, reason, format string, args ...any) *Error {
	return &Error{Kind: kind, Reason: reason, Message: fmt.Sprintf(format, args...)}
}
