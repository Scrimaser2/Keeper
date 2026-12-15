package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"fyne.io/fyne/v2"
	"photovault/internal/vault"
)

func loadAutomaticCompactionSettings(preferences fyne.Preferences, path string) vault.AutomaticCompactionSettings {
	defaults := vault.DefaultAutomaticCompactionSettings()
	if preferences == nil || path == "" {
		return defaults
	}
	var settings vault.AutomaticCompactionSettings
	if err := json.Unmarshal([]byte(preferences.String(automaticCompactionPreferenceKey(path))), &settings); err != nil {
		return defaults
	}
	return settings
}

func saveAutomaticCompactionSettings(preferences fyne.Preferences, path string, settings vault.AutomaticCompactionSettings) {
	if preferences == nil || path == "" {
		return
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		return
	}
	preferences.SetString(automaticCompactionPreferenceKey(path), string(encoded))
}

func saveLastCompactionResult(preferences fyne.Preferences, path, result string) {
	if preferences != nil && path != "" {
		preferences.SetString(automaticCompactionPreferenceKey(path)+".last", result)
	}
}

func loadLastCompactionResult(preferences fyne.Preferences, path string) string {
	if preferences == nil || path == "" {
		return ""
	}
	return preferences.String(automaticCompactionPreferenceKey(path) + ".last")
}

func automaticCompactionPreferenceKey(path string) string {
	clean, err := filepath.Abs(path)
	if err != nil {
		clean = filepath.Clean(path)
	}
	digest := sha256.Sum256([]byte(clean))
	return "storage.compaction." + hex.EncodeToString(digest[:12])
}
