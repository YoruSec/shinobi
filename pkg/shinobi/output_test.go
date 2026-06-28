package shinobi

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMatchFilter(t *testing.T) {
	hosts := []string{"api.example.com", "dev-api.example.com", "staging.example.com", "www.example.com"}

	got := MatchFilter(hosts, []string{"api"}, nil)
	if len(got) != 2 || !contains(got, "api.example.com") || !contains(got, "dev-api.example.com") {
		t.Errorf("match api = %v", got)
	}

	got = MatchFilter(hosts, nil, []string{"staging"})
	if contains(got, "staging.example.com") {
		t.Errorf("filter staging did not drop it: %v", got)
	}

	got = MatchFilter(hosts, []string{"api"}, []string{"dev"})
	if len(got) != 1 || got[0] != "api.example.com" {
		t.Errorf("match api + filter dev = %v, want [api.example.com]", got)
	}
}

func TestRenderPlain(t *testing.T) {
	results := []Result{
		{Host: "b.example.com", Input: "example.com"},
		{Host: "a.example.com", Input: "example.com"},
	}
	got := Render(results, &Options{})
	if got != "a.example.com\nb.example.com" {
		t.Errorf("plain render = %q", got)
	}
}

func TestRenderIP(t *testing.T) {
	results := []Result{
		{Host: "a.example.com", Input: "example.com", IPs: []string{"1.2.3.4", "5.6.7.8"}},
		{Host: "b.example.com", Input: "example.com"},
	}
	got := Render(results, &Options{IP: true})
	if !strings.Contains(got, "a.example.com [1.2.3.4, 5.6.7.8]") {
		t.Errorf("IP render missing IPs: %q", got)
	}
	if !strings.Contains(got, "b.example.com") {
		t.Errorf("IP render dropped host without IP: %q", got)
	}
}

func TestRenderJSONL(t *testing.T) {
	results := []Result{
		{Host: "a.example.com", Input: "example.com",
			Sources: []string{"crtsh", "alienvault"}, IPs: []string{"1.2.3.4"}},
	}
	got := Render(results, &Options{JSON: true, CollectSources: true, IP: true})
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(got), &obj); err != nil {
		t.Fatalf("invalid JSONL: %v (%q)", err, got)
	}
	if obj["host"] != "a.example.com" || obj["input"] != "example.com" {
		t.Errorf("bad host/input: %v", obj)
	}
	if _, ok := obj["sources"]; !ok {
		t.Errorf("missing sources with -cs: %v", obj)
	}
	if _, ok := obj["ip"]; !ok {
		t.Errorf("missing ip with -oI: %v", obj)
	}

	// without -cs, sources must be omitted
	got = Render(results, &Options{JSON: true})
	var obj2 map[string]interface{}
	if err := json.Unmarshal([]byte(got), &obj2); err != nil {
		t.Fatalf("invalid JSONL: %v", err)
	}
	if _, ok := obj2["sources"]; ok {
		t.Errorf("sources present without -cs: %v", obj2)
	}
}

func TestLoadPatternsComma(t *testing.T) {
	got := LoadPatterns([]string{"API,Dev"})
	if len(got) != 2 || got[0] != "api" || got[1] != "dev" {
		t.Errorf("LoadPatterns = %v (expected lowercased [api dev])", got)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
