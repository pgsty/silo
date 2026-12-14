// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import "testing"

func TestFTPServerAddresses(t *testing.T) {
	for _, test := range []struct {
		name     string
		args     []string
		host     string
		port     int
		publicIP string
	}{
		{"defaults", nil, "", 8021, ""},
		{"port only", []string{"address=:3021"}, "", 3021, ""},
		{"IPv4", []string{"address=127.0.0.1:2121"}, "127.0.0.1", 2121, "127.0.0.1"},
		{"IPv6", []string{"address=[::1]:2121"}, "::1", 2121, "::1"},
		{"public IP only", []string{"public-ip=203.0.113.5"}, "", 8021, "203.0.113.5"},
		{"behind NAT", []string{"address=10.0.0.5:2121", "public-ip=203.0.113.5"}, "10.0.0.5", 2121, "203.0.113.5"},
		{"public IP first", []string{"public-ip=203.0.113.5", "address=10.0.0.5:2121"}, "10.0.0.5", 2121, "203.0.113.5"},
		{"last address", []string{"address=127.0.0.1:2121", "address=:3021"}, "", 3021, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts, err := ftpServerOptions(test.args)
			if err != nil {
				t.Fatal(err)
			}
			if opts.Hostname != test.host || opts.Port != test.port {
				t.Errorf("listener = (%q, %d), want (%q, %d)", opts.Hostname, opts.Port, test.host, test.port)
			}
			if opts.PublicIP != test.publicIP {
				t.Errorf("PublicIP = %q, want %q", opts.PublicIP, test.publicIP)
			}
		})
	}
}

func TestFTPServerInvalidAddress(t *testing.T) {
	for _, arg := range []string{
		"address=127.0.0.1", "address=:0", "address=:65536", "address=:ftp",
		"public-ip=", "public-ip=ftp.example.org", "public-ip=2001:db8::1",
	} {
		if _, err := ftpServerOptions([]string{arg}); err == nil {
			t.Errorf("expected an error for %q", arg)
		}
	}
}
