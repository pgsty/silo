// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"fmt"
	"net/http"
	"testing"
)

// A service account expiry outside the allowed window is a client error. It
// must not be reported as an internal server error.
func TestToAdminAPIErrInvalidSvcAcctExpiration(t *testing.T) {
	for _, err := range []error{
		errInvalidSvcAcctExpiration,
		fmt.Errorf("create service account: %w", errInvalidSvcAcctExpiration),
	} {
		apiErr := toAdminAPIErr(context.Background(), err)
		if apiErr.HTTPStatusCode != http.StatusBadRequest {
			t.Errorf("%v: expected status %d, got %d", err, http.StatusBadRequest, apiErr.HTTPStatusCode)
		}
		if apiErr.Code != "XMinioAdminInvalidArgument" {
			t.Errorf("%v: expected code XMinioAdminInvalidArgument, got %s", err, apiErr.Code)
		}
		if apiErr.Description != err.Error() {
			t.Errorf("%v: expected description %q, got %q", err, err.Error(), apiErr.Description)
		}
	}
}
