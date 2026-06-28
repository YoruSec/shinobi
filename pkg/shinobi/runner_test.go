package shinobi

import (
	"context"
	"fmt"
	"testing"
)

func TestEnumerateAttribution(t *testing.T) {
	r := &Runner{
		opts: &Options{Timeout: 5},
		log:  NewLogger(&Options{Silent: true}),
		keys: map[string]string{},
	}
	sources := []Source{
		{Name: "alpha", Run: func(_ context.Context, d string, _ *Session) ([]string, error) {
			return []string{"a." + d, "shared." + d}, nil
		}},
		{Name: "beta", Run: func(_ context.Context, d string, _ *Session) ([]string, error) {
			return []string{"b." + d, "shared." + d, "*.wild." + d}, nil
		}},
		{Name: "boom", Run: func(_ context.Context, d string, _ *Session) ([]string, error) {
			return nil, fmt.Errorf("simulated failure")
		}},
	}

	found := r.enumerate(context.Background(), "example.com", sources)

	if got := keysOf(found["shared.example.com"]); len(got) != 2 {
		t.Errorf("shared.example.com sources = %v, want both alpha+beta", got)
	}
	if _, ok := found["wild.example.com"]; !ok {
		t.Errorf("wildcard not normalized to wild.example.com: %v", keysOfSet(found))
	}
	if _, ok := found["a.example.com"]; !ok {
		t.Errorf("a.example.com missing — a failing source killed the others")
	}
	if len(found) != 4 { // a, b, shared, wild
		t.Errorf("got %d hosts, want 4: %v", len(found), keysOfSet(found))
	}
}
