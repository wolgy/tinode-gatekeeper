// Package tinodeauth verifies a tinode username/password against a running
// Tinode server, so the admin panel can gate on a real chat account.
package tinodeauth

import (
	"context"
	"errors"
)

// ErrInvalidCredentials means Tinode rejected the username/password.
var ErrInvalidCredentials = errors.New("invalid credentials")

// Authenticator validates tinode credentials.
type Authenticator interface {
	// Validate returns the login on success, ErrInvalidCredentials on a rejected
	// login, or another error on transport/backend failure.
	Validate(ctx context.Context, user, pass string) (login string, err error)
}
