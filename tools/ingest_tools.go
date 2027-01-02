package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/SREsAreHumanToo/ARTEX-CC/ingest"
)

func RegisterIngestTools(reg *Registry, store Store, taskID, explorationID int64) {
	reg.Register(makeIngestScannerOutput(store, taskID, explorationID))
	reg.Register(makeIngestMasscan(store, taskID))
}

func makeIngestScannerOutput(store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "ingest_scanner_output",
		Category: CategoryEnrichment,
		Description: "Parse output from common security scanners and import the results as assets and/or findings. " +
			"Supported scanners: nmap (XML or greppable), nuclei (JSONL), httpx (JSONL), ffuf (JSON). " +
			"nmap hosts not reported up are skipped and counted in hosts_down, which means no probe got an answer from them, not that they have no open ports. A host whose address is not an IP, as a damaged or cut file leaves it, is skipped and counted in invalid_hosts. A -Pn host with no open, closed or unfiltered ports, " +
			"at least a tenth of whose filtered ports gave an unreachable reason (host-unreach, admin-prohibited, no-route and similar), " +
			"is not imported: the scan may never have reached it, so it is not known to have no open ports. Each such host is listed " +
			"in inconclusive_hosts and recorded as a fact (the first 100 of inconclusive_count). " +
			"The product, version, extra info and CPE names that nmap -sV detects are kept in the service's software field, from XML (-oX) only: " +
			"greppable output joins them into one string without the CPE names, so nothing is kept from it. A scan that detects none leaves the stored ones alone.\n" +
			"Each nuclei match of severity low or above becomes a finding without any check, and info matches are dropped. " +
			"They are stored as leads, and prove_goal refuses a lead until recorded evidence backs it: reproduce each one " +
			"through the recording proxy and bind it with bind_finding_traffic using role proof or verification, or run the " +
			"reproduction with capture_command_output and bind its output with bind_finding_evidence, or " +
			"dismiss_finding it as a false positive. " +
			"Run nuclei with -duc -ni, an explicit -rl, -proxy set to the recording proxy and -jsonl.",
		Schema: obj(map[string]any{
			"scanner": enm([]string{"nmap", "nuclei", "httpx", "ffuf"}, "scanner that produced the output"),
			"output":  str("the scanner output to parse"),
		}, "scanner", "output"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if taskID <= 0 {
				return errResult("ingest_scanner_output requires a task context"), nil
			}
			var a struct {
				Scanner string `json:"scanner"`
				Output  string `json:"output"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			scanner := strings.ToLower(strings.TrimSpace(a.Scanner))
			if scanner == "" {
				return errResult("scanner is required"), nil
			}
			output := strings.TrimSpace(a.Output)
			if output == "" {
				return errResult("output is required"), nil
			}

			var result *ingest.Result
			var err error
			switch scanner {
			case "nmap":
				result, err = ingest.ParseNmap(output)
			case "nuclei":
				result, err = ingest.ParseNuclei(output)
			case "httpx":
				result, err = ingest.ParseHttpx(output)
			case "ffuf":
				result, err = ingest.ParseFfuf(output)
			default:
				return errResult(fmt.Sprintf("unsupported scanner: %s", scanner)), nil
			}
			if err != nil {
				return errResult(fmt.Sprintf("parse %s output: %v", scanner, err)), nil
			}

			assetsCreated := 0
			findingsCreated := 0
			var errors []string

			for _, asset := range result.Assets {
				input := ingestAssetToInput(asset)
				if _, err := store.InsertAsset(ctx, taskID, input); err != nil {
					errors = append(errors, fmt.Sprintf("asset %s: %v", ingestAssetRef(asset), err))
					continue
				}
				assetsCreated++
			}

			for _, finding := range result.Findings {
				input := FindingInput{
					TaskID:        taskID,
					ExplorationID: explorationID,
					VulnClass:     finding.VulnClass,
					Name:          finding.Name,
					Severity:      finding.Severity,
					Summary:       finding.Summary,
					Evidence:      finding.Evidence,
					Worker:        "scanner:" + scanner,
					// Nobody has looked at this match yet, so it is a lead
					// rather than a finding that can prove a goal.
					Status: FindingStatusLead,
				}
				if _, _, err := store.AddFinding(ctx, input); err != nil {
					errors = append(errors, fmt.Sprintf("finding %s: %v", finding.Name, err))
					continue
				}
				findingsCreated++
			}

			var inconclusive []map[string]any
			factsCreated := 0
			for _, h := range result.Inconclusive[:min(len(result.Inconclusive), maxInconclusiveHosts)] {
				host := map[string]any{"ip": h.IP, "filtered_ports": h.FilteredPorts}
				reasons := ""
				if len(h.FilteredReasons) > 0 {
					host["filtered_reasons"] = h.FilteredReasons
					reasons = ": " + strings.Join(h.FilteredReasons, ", ")
				}
				inconclusive = append(inconclusive, host)
				payload := map[string]any{
					"summary": fmt.Sprintf("nmap: host %s scan inconclusive (0 open ports; %d filtered%s)", h.IP, h.FilteredPorts, reasons),
					"source":  "tool_output",
				}
				for k, v := range host {
					payload[k] = v
				}
				if _, err := store.AddFact(ctx, explorationID, 0, payload, nil); err != nil {
					errors = append(errors, fmt.Sprintf("fact %s: %v", h.IP, err))
					continue
				}
				factsCreated++
			}

			out := map[string]any{
				"assets_created":   assetsCreated,
				"findings_created": findingsCreated,
			}
			if len(errors) > 0 {
				out["errors"] = errors
			}
			if result.HostsDown > 0 {
				out["hosts_down"] = result.HostsDown
			}
			if result.InvalidHosts > 0 {
				out["invalid_hosts"] = result.InvalidHosts
			}
			if result.FilteredPorts > 0 {
				out["filtered_ports"] = result.FilteredPorts
				if len(result.FilteredReasons) > 0 {
					out["filtered_reasons"] = result.FilteredReasons
				}
			}
			if n := len(result.Inconclusive); n > 0 {
				out["inconclusive_count"] = n
				out["inconclusive_hosts"] = inconclusive
				out["facts_created"] = factsCreated
			}
			if len(errors) > 0 {
				return notedResult("errors", out)
			}
			return jsonResult(out)
		},
	}
}

const maxInconclusiveHosts = 100

func ingestAssetToInput(a ingest.Asset) AssetInput {
	input := AssetInput{
		Type:   a.Type,
		Domain: a.Domain,
		IP:     a.IP,
	}
	if a.Port > 0 {
		input.Port = a.Port
	}
	if a.Proto != "" {
		input.Proto = a.Proto
	}
	if a.ServiceName != "" {
		input.ServiceName = a.ServiceName
	}
	if a.URL != "" {
		input.URL = a.URL
	}
	if a.Method != "" {
		input.Method = a.Method
	}
	if len(a.Technologies) > 0 {
		input.Technologies = a.Technologies
	}
	if a.Software != nil {
		sw := Software(*a.Software)
		input.Software = &sw
	}
	if a.StatusCode > 0 {
		sc := a.StatusCode
		input.StatusCode = &sc
	}
	if a.PageTitle != "" {
		input.PageTitle = a.PageTitle
	}
	if a.ContentLength > 0 {
		cl := a.ContentLength
		input.ContentLength = &cl
	}
	return input
}

func ingestAssetRef(a ingest.Asset) string {
	if a.URL != "" {
		return RedactURLUserinfo(a.URL)
	}
	if a.Domain != "" {
		return a.Domain
	}
	if a.IP != "" {
		return a.IP
	}
	return a.Type
}

func makeIngestMasscan(store Store, taskID int64) Tool {
	return Tool{
		Name:     "ingest_masscan",
		Category: CategoryEnrichment,
		Description: "Parse masscan output (XML or JSON) and import discovered hosts and open ports as assets. " +
			"Masscan produces nmap-compatible XML or its own JSON list format. A host whose address is not an IP is skipped and counted in invalid_hosts.",
		Schema: obj(map[string]any{
			"format": enm([]string{"xml", "json"}, "output format: xml or json"),
			"data":   str("the masscan output to parse"),
		}, "format", "data"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if taskID <= 0 {
				return errResult("ingest_masscan requires a task context"), nil
			}
			var a struct {
				Format string `json:"format"`
				Data   string `json:"data"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			format := strings.ToLower(strings.TrimSpace(a.Format))
			if format == "" {
				return errResult("format is required"), nil
			}
			data := strings.TrimSpace(a.Data)
			if data == "" {
				return errResult("data is required"), nil
			}

			var results []ingest.Result
			var err error
			switch format {
			case "xml":
				results, err = ingest.ParseMasscanXML(strings.NewReader(data))
			case "json":
				results, err = ingest.ParseMasscanJSON(strings.NewReader(data))
			default:
				return errResult(fmt.Sprintf("unsupported format: %s (use xml or json)", format)), nil
			}
			if err != nil {
				return errResult(fmt.Sprintf("parse masscan %s: %v", format, err)), nil
			}

			assetsCreated := 0
			var errors []string
			for _, r := range results {
				for _, asset := range r.Assets {
					input := ingestAssetToInput(asset)
					if _, err := store.InsertAsset(ctx, taskID, input); err != nil {
						errors = append(errors, fmt.Sprintf("asset %s: %v", ingestAssetRef(asset), err))
						continue
					}
					assetsCreated++
				}
			}

			invalidHosts := 0
			for _, r := range results {
				invalidHosts += r.InvalidHosts
			}

			out := map[string]any{
				"assets_created":   assetsCreated,
				"findings_created": 0,
			}
			if invalidHosts > 0 {
				out["invalid_hosts"] = invalidHosts
			}
			if len(errors) > 0 {
				out["errors"] = errors
			}
			return jsonResult(out)
		},
	}
}
