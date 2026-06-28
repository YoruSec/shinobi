// Command shinobi is a passive subdomain enumeration tool.
//
//	shinobi -d example.com
//
// 忍 — YoruSec
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/yorusec/shinobi/pkg/shinobi"
)

// stringSlice is a repeatable, comma-splitting flag value.
type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func main() {
	opts := &shinobi.Options{}
	var domains, sources, excludeSources, match, filter, resolvers stringSlice
	var showVersion bool

	fs := flag.NewFlagSet("shinobi", flag.ExitOnError)
	fs.Usage = usage

	// input
	fs.Var(&domains, "d", "")
	fs.Var(&domains, "domain", "")
	fs.StringVar(&opts.DomainList, "dL", "", "")
	fs.StringVar(&opts.DomainList, "domain-list", "", "")
	// sources
	fs.Var(&sources, "s", "")
	fs.Var(&sources, "sources", "")
	fs.Var(&excludeSources, "es", "")
	fs.Var(&excludeSources, "exclude-sources", "")
	fs.BoolVar(&opts.Recursive, "recursive", false, "")
	fs.BoolVar(&opts.ListSources, "ls", false, "")
	fs.BoolVar(&opts.ListSources, "list-sources", false, "")
	// filter
	fs.Var(&match, "m", "")
	fs.Var(&match, "match", "")
	fs.Var(&filter, "f", "")
	fs.Var(&filter, "filter", "")
	// resolution
	fs.BoolVar(&opts.Resolve, "r", false, "")
	fs.BoolVar(&opts.Resolve, "resolve", false, "")
	fs.BoolVar(&opts.Resolve, "active", false, "")
	fs.BoolVar(&opts.IP, "oI", false, "")
	fs.BoolVar(&opts.IP, "ip", false, "")
	fs.Var(&resolvers, "resolvers", "")
	fs.StringVar(&opts.ResolverList, "resolver-list", "", "")
	fs.IntVar(&opts.Concurrency, "c", 100, "")
	fs.IntVar(&opts.Concurrency, "concurrency", 100, "")
	// output
	fs.StringVar(&opts.Output, "o", "", "")
	fs.StringVar(&opts.Output, "output", "", "")
	fs.StringVar(&opts.OutputDir, "oD", "", "")
	fs.StringVar(&opts.OutputDir, "output-dir", "", "")
	fs.BoolVar(&opts.JSON, "oJ", false, "")
	fs.BoolVar(&opts.JSON, "json", false, "")
	fs.BoolVar(&opts.CollectSources, "cs", false, "")
	fs.BoolVar(&opts.CollectSources, "collect-sources", false, "")
	fs.BoolVar(&opts.Silent, "silent", false, "")
	fs.BoolVar(&opts.Verbose, "v", false, "")
	fs.BoolVar(&opts.Verbose, "verbose", false, "")
	fs.BoolVar(&opts.NoColor, "nc", false, "")
	fs.BoolVar(&opts.NoColor, "no-color", false, "")
	// network
	fs.IntVar(&opts.Timeout, "t", 30, "")
	fs.IntVar(&opts.Timeout, "timeout", 30, "")
	fs.IntVar(&opts.MaxTime, "max-time", 0, "")
	fs.StringVar(&opts.Proxy, "proxy", "", "")
	fs.BoolVar(&opts.Insecure, "k", false, "")
	fs.BoolVar(&opts.Insecure, "insecure", false, "")
	// meta
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "V", false, "")

	_ = fs.Parse(os.Args[1:])

	if showVersion {
		fmt.Printf("shinobi %s\n", shinobi.Version)
		return
	}

	opts.Domains = domains
	opts.Sources = sources
	opts.ExcludeSources = excludeSources
	opts.Match = match
	opts.Filter = filter
	opts.Resolvers = resolvers

	if !opts.Silent && !opts.ListSources {
		printBanner(opts.NoColor)
	}

	runner, err := shinobi.NewRunner(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
	if err := runner.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}
}

func printBanner(noColor bool) {
	art := `
     _     _             _     _ 
 ___| |__ (_)_ __   ___ | |__ (_)
/ __| '_ \| | '_ \ / _ \| '_ \| |
\__ \ | | | | | | | (_) | |_) | |
|___/_| |_|_|_| |_|\___/|_.__/|_|
   忍 Passive subdomain enumeration  v` + shinobi.Version + `
`
	if !noColor && isStderrTerminal() {
		art = "\033[35m" + art + "\033[0m"
	}
	fmt.Fprintln(os.Stderr, art)
}

func isStderrTerminal() bool {
	info, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func usage() {
	fmt.Fprint(os.Stderr, `shinobi `+shinobi.Version+` — fast passive subdomain enumeration (夜 YoruSec)

usage:
  shinobi -d example.com [flags]

input:
  -d,  -domain         target domain (repeatable, or comma-separated)
  -dL, -domain-list    file with one domain per line
  (stdin)              piped domains are read when no -d/-dL is given

sources:
  -s,  -sources        comma-separated sources to use
  -es, -exclude-sources  sources to skip
  -recursive           re-query recursive-capable sources on discovered subdomains
  -ls, -list-sources   list all sources and exit

filter:
  -m,  -match          keep only subdomains containing pattern (substring/file)
  -f,  -filter         drop subdomains containing pattern (substring/file)

resolution:
  -r,  -resolve, -active  keep only subdomains that resolve (A/AAAA)
  -oI, -ip             include resolved IPs in output (implies -resolve)
  -resolvers           comma-separated DNS resolvers (default 1.1.1.1,8.8.8.8,9.9.9.9)
  -resolver-list       file with one resolver per line
  -c,  -concurrency    DNS resolver concurrency (default 100)

output:
  -o,  -output         write results to a file (still streams to stdout)
  -oD, -output-dir     write one file per domain into a directory
  -oJ, -json           JSON Lines output (one object per subdomain)
  -cs, -collect-sources  include per-subdomain source attribution (JSON only)
  -silent              only print subdomains (no banner/summary)
  -v,  -verbose        show per-source result counts
  -nc, -no-color       disable color

network:
  -t,  -timeout        per-request timeout in seconds (default 30)
  -max-time            global cap on enumeration time, minutes (0 = none)
  -proxy               HTTP proxy, e.g. http://127.0.0.1:8080
  -k,  -insecure       skip TLS certificate verification

  -V,  -version        show version

examples:
  shinobi -d example.com
  echo example.com | shinobi -silent | httpx -title
  shinobi -d example.com,other.com -r -oI -o live.txt
  shinobi -dL roots.txt -oD out/ -oJ -cs
  shinobi -d example.com -m api,dev -f staging
`)
}
