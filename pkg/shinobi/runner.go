package shinobi

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Runner is the top-level orchestrator.
type Runner struct {
	opts *Options
	keys map[string]string
	log  *Logger
	sess *Session
}

// NewRunner validates options and builds the HTTP session.
func NewRunner(opts *Options) (*Runner, error) {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 100
	}
	keys := LoadKeys()
	sess, err := NewSession(opts, keys)
	if err != nil {
		return nil, err
	}
	return &Runner{opts: opts, keys: keys, log: NewLogger(opts), sess: sess}, nil
}

// Run executes the full enumeration across all targets.
func (r *Runner) Run() error {
	if r.opts.ListSources {
		r.listSources()
		return nil
	}

	known := make(map[string]bool)
	for _, s := range AllSources() {
		known[s.Name] = true
	}
	for _, s := range r.opts.Sources {
		if !known[s] {
			return fmt.Errorf("unknown source: %s", s)
		}
	}

	domains, err := r.gatherTargets()
	if err != nil {
		return err
	}
	if len(domains) == 0 {
		return fmt.Errorf("no target specified — use -d, -dL, or pipe via stdin (see -h)")
	}

	chosen := r.selectSources(false)
	if len(chosen) == 0 {
		return fmt.Errorf("no runnable sources selected")
	}

	parent := context.Background()
	if r.opts.MaxTime > 0 {
		var cancel context.CancelFunc
		parent, cancel = context.WithTimeout(parent, time.Duration(r.opts.MaxTime)*time.Minute)
		defer cancel()
	}

	if r.opts.OutputDir != "" {
		if err := os.MkdirAll(r.opts.OutputDir, 0o755); err != nil {
			return err
		}
	}

	var all []Result
	seen := make(map[string]bool)
	for _, domain := range domains {
		results := r.processDomain(parent, domain, chosen)

		if r.opts.OutputDir != "" {
			ext := "txt"
			if r.opts.JSON {
				ext = "json"
			}
			path := filepath.Join(r.opts.OutputDir, domain+"."+ext)
			if err := os.WriteFile(path, []byte(appendNL(Render(results, r.opts))), 0o644); err != nil {
				r.log.Warn("cannot write %s: %v", path, err)
			}
		}
		for _, res := range results {
			if !seen[res.Host] {
				seen[res.Host] = true
				all = append(all, res)
			}
		}
	}

	text := Render(all, r.opts)
	if text != "" {
		fmt.Println(text)
	}
	if r.opts.Output != "" {
		if err := os.WriteFile(r.opts.Output, []byte(appendNL(text)), 0o644); err != nil {
			return err
		}
		r.log.Step("wrote %d subdomains to %s", len(all), r.opts.Output)
	}
	r.log.Good("done — %s unique subdomains across %d target(s)",
		r.log.Bold(fmt.Sprintf("%d", len(all))), len(domains))
	return nil
}

func (r *Runner) processDomain(parent context.Context, domain string, chosen []Source) []Result {
	r.log.Step("enumerating %s via %d sources", r.log.Bold(domain), len(chosen))
	found := r.enumerate(parent, domain, chosen)

	if r.opts.Recursive && len(found) > 0 {
		recSources := r.selectSources(true)
		seeds := keysOfSet(found)
		r.log.Step("recursive pass over %d hosts via %d sources", len(seeds), len(recSources))
		for _, seed := range seeds {
			for h, srcs := range r.enumerate(parent, seed, recSources) {
				if found[h] == nil {
					found[h] = make(map[string]struct{})
				}
				for s := range srcs {
					found[h][s] = struct{}{}
				}
			}
		}
	}

	ips := make(map[string][]string)
	if r.opts.Resolve || r.opts.IP {
		if len(found) > 0 {
			r.log.Step("resolving %d candidates...", len(found))
			resolver := NewResolver(r.resolvers(), minDur(r.opts.TimeoutDuration(), 5*time.Second))
			if resolver.IsWildcard(context.Background(), domain) {
				r.log.Err("wildcard DNS detected — resolved results may include false positives")
			}
			ips = ResolveAll(context.Background(), keysOfSet(found), resolver, r.opts.Concurrency)
			for h := range found {
				if _, ok := ips[h]; !ok {
					delete(found, h)
				}
			}
			r.log.Good("%d resolved live", len(found))
		}
	}

	hosts := MatchFilter(keysOfSet(found), LoadPatterns(r.opts.Match), LoadPatterns(r.opts.Filter))
	results := make([]Result, 0, len(hosts))
	for _, h := range hosts {
		results = append(results, Result{
			Host:    h,
			Input:   domain,
			Sources: keysOf(found[h]),
			IPs:     ips[h],
		})
	}
	return results
}

// enumerate runs the chosen sources concurrently and returns host -> source set.
func (r *Runner) enumerate(parent context.Context, domain string, sources []Source) map[string]map[string]struct{} {
	found := make(map[string]map[string]struct{})
	var mu sync.Mutex
	var wg sync.WaitGroup

	cap := r.opts.TimeoutDuration() * 3 // per-source backstop against hangs
	if cap < 45*time.Second {
		cap = 45 * time.Second
	}

	for _, src := range sources {
		wg.Add(1)
		go func(src Source) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(parent, cap)
			defer cancel()

			raw, err := src.Run(ctx, domain, r.sess)
			if err != nil {
				r.log.Warn("%-16s %v", src.Name, err)
				return
			}
			clean := NormalizeMany(raw, domain)
			mu.Lock()
			for h := range clean {
				if found[h] == nil {
					found[h] = make(map[string]struct{})
				}
				found[h][src.Name] = struct{}{}
			}
			mu.Unlock()
			if r.opts.Verbose {
				r.log.Good("%-16s %5d subdomains", src.Name, len(clean))
			}
		}(src)
	}
	wg.Wait()
	return found
}

func (r *Runner) selectSources(recursiveOnly bool) []Source {
	var want, skip map[string]bool
	if len(r.opts.Sources) > 0 {
		want = toSet(r.opts.Sources)
	}
	if len(r.opts.ExcludeSources) > 0 {
		skip = toSet(r.opts.ExcludeSources)
	}
	var chosen []Source
	for _, s := range AllSources() {
		if want != nil && !want[s.Name] {
			continue
		}
		if skip != nil && skip[s.Name] {
			continue
		}
		if recursiveOnly && !s.Recursive {
			continue
		}
		if s.Free() || r.keys[s.Key] != "" {
			chosen = append(chosen, s)
		} else if want != nil {
			r.log.Warn("skipping %s: no API key configured", s.Name)
		}
	}
	return chosen
}

func (r *Runner) resolvers() []string {
	if r.opts.ResolverList != "" {
		if data, err := os.ReadFile(r.opts.ResolverList); err == nil {
			var out []string
			for _, l := range strings.Split(string(data), "\n") {
				if l = strings.TrimSpace(l); l != "" {
					out = append(out, l)
				}
			}
			if len(out) > 0 {
				return out
			}
		} else {
			r.log.Warn("cannot read %s: %v", r.opts.ResolverList, err)
		}
	}
	if len(r.opts.Resolvers) > 0 {
		return r.opts.Resolvers
	}
	return DefaultResolvers
}

func (r *Runner) gatherTargets() ([]string, error) {
	var domains []string
	for _, d := range r.opts.Domains {
		domains = append(domains, strings.ToLower(strings.TrimSpace(d)))
	}
	if r.opts.DomainList != "" {
		data, err := os.ReadFile(r.opts.DomainList)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %w", r.opts.DomainList, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(strings.ToLower(line)); line != "" && !strings.HasPrefix(line, "#") {
				domains = append(domains, line)
			}
		}
	}
	if len(domains) == 0 && !isTerminal(os.Stdin) {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if line := strings.TrimSpace(strings.ToLower(sc.Text())); line != "" && !strings.HasPrefix(line, "#") {
				domains = append(domains, line)
			}
		}
	}
	return dedupe(domains), nil
}

func (r *Runner) listSources() {
	fmt.Fprintln(os.Stderr, r.log.Bold("Available sources:"))
	for _, s := range AllSources() {
		var tag string
		switch {
		case s.Free():
			tag = r.log.wrap(cGreen, "free")
		case r.keys[s.Key] != "":
			tag = r.log.wrap(cCyan, "key set")
		default:
			tag = r.log.wrap(cDim, "needs key")
		}
		var flags []string
		if s.Name == "urlscan" {
			flags = append(flags, "key optional")
		}
		if s.Recursive {
			flags = append(flags, "recursive")
		}
		extra := ""
		if len(flags) > 0 {
			extra = " (" + strings.Join(flags, ", ") + ")"
		}
		fmt.Fprintf(os.Stderr, "  %-16s %s%s\n", s.Name, tag, extra)
	}
}

// ---- small helpers ----------------------------------------------------------

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

func keysOfSet(m map[string]map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func keysOf(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dedupe(items []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, i := range items {
		if i != "" && !seen[i] {
			seen[i] = true
			out = append(out, i)
		}
	}
	return out
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func appendNL(s string) string {
	if s == "" {
		return ""
	}
	return s + "\n"
}
