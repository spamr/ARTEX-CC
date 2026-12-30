package main

import (
	"log/slog"
	"os"

	"github.com/SREsAreHumanToo/ARTEX-CC/nvd"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// startCVELookup registers cve_lookup when --cve-lookup or ARTEX_CVE_LOOKUP asks
// for it, and returns its source, or nil. It is off by default because each lookup
// tells a third party what software a target runs.
func startCVELookup(flagSet bool, reg *tools.Registry) *nvd.Client {
	if !flagSet && !envEnabled("ARTEX_CVE_LOOKUP") {
		return nil
	}
	key := os.Getenv("ARTEX_NVD_API_KEY")
	client := nvd.New(key)
	tools.RegisterCVETools(reg, client)
	slog.Info("CVE lookup enabled; cve_lookup sends product names and versions to the NVD", "api_key", key != "")
	return client
}
