package shinobi

import "time"

// Version is the current release of shinobi.
const Version = "1.0.0"

// Options holds all runtime configuration, populated from CLI flags.
type Options struct {
	Domains        []string
	DomainList     string
	Sources        []string
	ExcludeSources []string
	Recursive      bool
	ListSources    bool

	Match  []string
	Filter []string

	Resolve      bool
	IP           bool
	Resolvers    []string
	ResolverList string
	Concurrency  int

	Output         string
	OutputDir      string
	JSON           bool
	CollectSources bool
	Silent         bool
	Verbose        bool
	NoColor        bool

	Timeout  int
	MaxTime  int
	Proxy    string
	Insecure bool
}

// TimeoutDuration returns the per-request timeout as a time.Duration.
func (o *Options) TimeoutDuration() time.Duration {
	return time.Duration(o.Timeout) * time.Second
}

// DefaultResolvers is used when the user supplies none.
var DefaultResolvers = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}
