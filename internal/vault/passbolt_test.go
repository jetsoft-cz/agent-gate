package vault

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/passbolt/go-passbolt/api"
)

// Only an OTP the Passbolt server rejected is ErrOTP; transport failures and
// server errors during the MFA verify call, and any other login failure, are
// ErrUnavailable. The three outcomes are distinct.
func TestClassifyLoginFailure(t *testing.T) {
	transport := fmt.Errorf("doing Request: %w", &net.OpError{Op: "dial", Err: errors.New("connection refused")})
	for _, c := range []struct {
		name           string
		err, verifyErr error
		want           error
	}{
		{"rejected", fmt.Errorf("handling MFA callback: %w", &api.APIError{StatusCode: 400}), &api.APIError{StatusCode: 400}, ErrOTP},
		{"forbidden", errors.New("x"), &api.APIError{StatusCode: 403}, ErrOTP},
		{"verify transport", fmt.Errorf("handling MFA callback: %w", transport), transport, ErrUnavailable},
		{"verify server error", errors.New("x"), &api.APIError{StatusCode: 500}, ErrUnavailable},
		{"verify throttled", errors.New("x"), &api.APIError{StatusCode: 429}, ErrUnavailable},
		{"login transport", transport, nil, ErrUnavailable},
		{"login refused", &api.APIError{StatusCode: 400}, nil, ErrUnavailable},
		{"format", ErrOTPFormat, nil, ErrOTPFormat},
	} {
		got := classify(c.err, c.verifyErr)
		for _, e := range []error{ErrOTP, ErrUnavailable, ErrOTPFormat} {
			if errors.Is(got, e) != (e == c.want) {
				t.Errorf("%s: got %v, want only %v", c.name, got, c.want)
			}
		}
	}
	if classify(nil, nil) != nil {
		t.Error("nil error classified")
	}
}
