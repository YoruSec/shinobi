package shinobi

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
)

// Result is one discovered subdomain plus its provenance.
type Result struct {
	Host    string
	Input   string
	Sources []string
	IPs     []string
}

// LoadPatterns expands match/filter values: each value is either a path to a
// file (one pattern per line) or a comma-separated list. Returns lowercased
// substrings.
func LoadPatterns(values []string) []string {
	var out []string
	for _, v := range values {
		if data, err := os.ReadFile(v); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if line = strings.TrimSpace(strings.ToLower(line)); line != "" {
					out = append(out, line)
				}
			}
			continue
		}
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(strings.ToLower(part)); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// MatchFilter keeps hosts containing any match pattern and drops hosts
// containing any filter pattern.
func MatchFilter(hosts []string, match, filter []string) []string {
	var out []string
	for _, h := range hosts {
		if len(match) > 0 && !containsAny(h, match) {
			continue
		}
		if len(filter) > 0 && containsAny(h, filter) {
			continue
		}
		out = append(out, h)
	}
	return out
}

func containsAny(h string, patterns []string) bool {
	for _, p := range patterns {
		if strings.Contains(h, p) {
			return true
		}
	}
	return false
}

// Render produces the output string for a set of results.
func Render(results []Result, opts *Options) string {
	sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })

	var b strings.Builder
	if opts.JSON {
		for _, r := range results {
			obj := map[string]interface{}{"host": r.Host, "input": r.Input}
			if opts.CollectSources {
				srcs := append([]string(nil), r.Sources...)
				sort.Strings(srcs)
				obj["sources"] = srcs
			}
			if opts.IP && len(r.IPs) > 0 {
				obj["ip"] = r.IPs
			}
			line, _ := json.Marshal(obj)
			b.Write(line)
			b.WriteByte('\n')
		}
	} else {
		for _, r := range results {
			b.WriteString(r.Host)
			if opts.IP && len(r.IPs) > 0 {
				b.WriteString(" [")
				b.WriteString(strings.Join(r.IPs, ", "))
				b.WriteByte(']')
			}
			b.WriteByte('\n')
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
