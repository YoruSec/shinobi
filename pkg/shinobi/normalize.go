package shinobi

import (
	"net/url"
	"regexp"
	"strings"
)

var hostnameRe = regexp.MustCompile(
	`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}$`,
)

// Normalize cleans a raw candidate and returns a valid subdomain of domain,
// or "" if the candidate is not a strict, well-formed subdomain.
func Normalize(name, domain string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimRight(name, ".")
	if name == "" {
		return ""
	}
	if strings.Contains(name, "://") {
		if u, err := url.Parse(name); err == nil && u.Hostname() != "" {
			name = u.Hostname()
		} else {
			return ""
		}
	}
	name = strings.TrimLeft(name, "*.") // strip wildcard and leading dots
	if i := strings.IndexByte(name, ':'); i >= 0 {
		name = name[:i] // strip port
	}
	if name == "" || strings.ContainsAny(name, "@/ ") {
		return ""
	}
	if !strings.HasSuffix(name, "."+domain) || name == domain {
		return ""
	}
	if !hostnameRe.MatchString(name) {
		return ""
	}
	return name
}

// NormalizeMany cleans a slice of candidates into a deduplicated set.
func NormalizeMany(names []string, domain string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, n := range names {
		if cleaned := Normalize(n, domain); cleaned != "" {
			out[cleaned] = struct{}{}
		}
	}
	return out
}
