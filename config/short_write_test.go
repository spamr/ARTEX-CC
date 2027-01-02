//go:build linux || darwin

package config

import (
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/internal/shortwrite"
)

func TestSaveEngagementOnAFullDiskKeepsTheOldOne(t *testing.T) {
	dir := t.TempDir()
	if err := SaveEngagement(dir, EngagementConfig{TaskID: 1, Goal: "first"}); err != nil {
		t.Fatal(err)
	}
	restore := shortwrite.Limit(t, 100)
	err := SaveEngagement(dir, EngagementConfig{TaskID: 2, Description: strings.Repeat("x", 200)})
	restore()
	if err == nil {
		t.Error("the cut write was not reported")
	}
	if cfg, err := LoadEngagement(dir); err != nil || cfg.TaskID != 1 || cfg.Goal != "first" {
		t.Errorf("config = %+v, %v, want the first engagement", cfg, err)
	}
}
