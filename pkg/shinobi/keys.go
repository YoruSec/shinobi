package shinobi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// LoadKeys loads API keys, with environment variables overriding the optional
// ~/.config/shinobi/keys.json file. Keys with empty values are dropped.
func LoadKeys() map[string]string {
	keys := make(map[string]string)

	if home, err := os.UserHomeDir(); err == nil {
		path := filepath.Join(home, ".config", "shinobi", "keys.json")
		if data, err := os.ReadFile(path); err == nil {
			var m map[string]string
			if json.Unmarshal(data, &m) == nil {
				for k, v := range m {
					if v != "" && !strings.HasPrefix(k, "_") {
						keys[strings.ToLower(k)] = v
					}
				}
			}
		}
	}

	names := []string{"urlscan"}
	for _, s := range AllSources() {
		names = append(names, s.Name)
	}
	for _, n := range names {
		if v := os.Getenv("SHINOBI_" + strings.ToUpper(n)); v != "" {
			keys[n] = v
		} else if v := os.Getenv(strings.ToUpper(n) + "_API_KEY"); v != "" {
			keys[n] = v
		}
	}
	return keys
}
