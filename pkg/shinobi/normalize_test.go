package shinobi

import "testing"

func TestNormalize(t *testing.T) {
	domain := "example.com"
	cases := []struct {
		in, want string
	}{
		{"api.example.com", "api.example.com"},
		{"*.api.example.com", "api.example.com"},
		{"  WWW.Example.COM  ", "www.example.com"},
		{"https://shop.example.com/path", "shop.example.com"},
		{"mail.example.com.", "mail.example.com"},
		{"dev.example.com:8443", "dev.example.com"},
		{"a_b.example.com", "a_b.example.com"},
		{"foo.bar.example.com", "foo.bar.example.com"},
		{"example.com", ""},            // apex excluded
		{"evil.com", ""},               // different domain
		{"user@example.com", ""},       // email rejected
		{"notexample.com", ""},         // suffix trick
		{"sub.notexample.com", ""},     // suffix trick
		{"", ""},                       // empty
	}
	for _, c := range cases {
		if got := Normalize(c.in, domain); got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeMany(t *testing.T) {
	raw := []string{
		"*.api.example.com", "www.example.com", "www.example.com", // dup
		"evil.com", "mail.example.com",
	}
	got := NormalizeMany(raw, "example.com")
	want := map[string]struct{}{
		"api.example.com":  {},
		"www.example.com":  {},
		"mail.example.com": {},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d unique, want %d: %v", len(got), len(want), got)
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %q", k)
		}
	}
}
