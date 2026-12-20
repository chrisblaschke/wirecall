package contracts

import (
	"context"
	"errors"
)

// Process exit codes shared by the CLI and reported in ErrorDetail.ExitCode.
const (
	ExitOK              = 0 // success, including empty lists and partial results
	ExitRuntime         = 1 // unexpected failure, timeout, unreachable host
	ExitUsage           = 2 // bad flags or arguments
	ExitConfig          = 3 // missing or invalid configuration (e.g. SEC_EDGAR_USER_AGENT)
	ExitPolicy          = 4 // SSRF, scope or request-cap refusal by wirecall itself
	ExitAudit           = 5 // audit-skill found issues at or above --fail-on
	ExitUpstreamRefused = 6 // 429, LinkedIn 999, sign-in wall, challenge page, port 25 blocked
	ExitNotFound        = 7 // a single-target lookup that does not exist
)

// Stable ErrorDetail.Code values.
const (
	CodeRuntime         = "runtime"
	CodeTimeout         = "timeout"
	CodeUsage           = "usage"
	CodeConfig          = "config"
	CodePolicy          = "policy"
	CodeAudit           = "audit"
	CodeUpstreamRefused = "upstream_refused"
	CodeNotFound        = "not_found"
)

// ErrorDetail describes a safe-to-display failure and any retry guidance.
// It never contains credentials or raw request bodies.
type ErrorDetail struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	ExitCode          int    `json:"exit_code"`
	StatusCode        int    `json:"status_code,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
	NextAction        string `json:"next_action,omitempty"`
}

func (e *ErrorDetail) Error() string { return e.Message }

// Errorf-free constructors keep call sites short and codes consistent.
func UsageError(msg string) *ErrorDetail {
	return &ErrorDetail{Code: CodeUsage, Message: msg, ExitCode: ExitUsage}
}
func ConfigError(msg, next string) *ErrorDetail {
	return &ErrorDetail{Code: CodeConfig, Message: msg, ExitCode: ExitConfig, NextAction: next}
}
func PolicyError(msg string) *ErrorDetail {
	return &ErrorDetail{Code: CodePolicy, Message: msg, ExitCode: ExitPolicy}
}
func NotFoundError(msg string) *ErrorDetail {
	return &ErrorDetail{Code: CodeNotFound, Message: msg, ExitCode: ExitNotFound}
}

// ErrorFrom maps any error to an ErrorDetail: *ErrorDetail passes through,
// *NetError maps by kind, context deadlines become timeouts, and anything
// else is a runtime error. Returns nil for a nil error.
func ErrorFrom(err error) *ErrorDetail {
	if err == nil {
		return nil
	}
	if d, ok := errors.AsType[*ErrorDetail](err); ok {
		return d
	}
	if n, ok := errors.AsType[*NetError](err); ok {
		return n.Detail()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &ErrorDetail{Code: CodeTimeout, Message: "deadline exceeded", ExitCode: ExitRuntime, NextAction: "retry with a longer --timeout"}
	}
	return &ErrorDetail{Code: CodeRuntime, Message: err.Error(), ExitCode: ExitRuntime}
}
