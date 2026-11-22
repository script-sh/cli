package api

import "testing"

func TestPlainHttpIsRefusedUnlessLocalOrInsecure(t *testing.T) {
	for server, allowed := range map[string]bool{
		"https://api.example.com":   true,
		"http://api.example.com":    false,
		"http://localhost:8000":     true,
		"http://127.10.0.1":         true,
		"http://[::1]:8000":         true,
		"http://127.0.0.1.nip.io":   false,
		"ftp://api.example.com":     false,
		"http://[::ffff:127.0.0.1]": true,
	} {
		if err := CheckServer(server, false); (err == nil) != allowed {
			t.Errorf("%s: %v", server, err)
		}
	}
	if err := CheckServer("http://api.example.com", true); err != nil {
		t.Errorf("--insecure: %v", err)
	}
}
