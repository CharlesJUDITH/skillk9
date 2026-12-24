package audit

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var sarifLevel = map[Severity]string{Critical: "error", High: "error", Medium: "warning", Low: "note", Info: "note"}
var securitySeverity = map[Severity]float64{Critical: 9.5, High: 8.0, Medium: 5.0, Low: 2.0, Info: 0.0}

// SARIF builds a SARIF 2.1.0 document, so findings show up in GitHub code scanning and other CI tools.
func SARIF(rs []*Report, version string) map[string]any {
	base, _ := os.Getwd()
	if b, err := filepath.EvalSymlinks(base); err == nil {
		base = b
	}
	details := map[string]string{}
	for _, r := range append(append([]Rule{}, CodeRules...), ProseRules...) {
		details[r.ID] = r.Detail
	}
	rules := map[string]map[string]any{}
	sev := map[string]float64{}
	results := []map[string]any{}
	for _, rep := range rs {
		root, err := filepath.EvalSymlinks(rep.Root)
		if err != nil {
			root = rep.Root
		}
		for _, f := range rep.Findings {
			name := strings.SplitN(f.Title, " (", 2)[0]
			if _, ok := rules[f.Rule]; !ok {
				d := details[f.Rule]
				if d == "" {
					d = f.Detail
				}
				if d == "" {
					d = name
				}
				rules[f.Rule] = map[string]any{"id": f.Rule, "name": name,
					"shortDescription": map[string]any{"text": name}, "fullDescription": map[string]any{"text": d},
					"properties": map[string]any{"tags": []string{"security", f.Category}}}
			}
			if securitySeverity[f.Severity] > sev[f.Rule] {
				sev[f.Rule] = securitySeverity[f.Severity]
			}
			file := f.File
			if file == "" {
				file = "SKILL.md"
				if rep.Kind == KindPlugin {
					file = manifestPath
				}
			}
			p := filepath.Join(root, filepath.FromSlash(file))
			uri := p
			if rel, err := filepath.Rel(base, p); err == nil && !strings.HasPrefix(rel, "..") {
				uri = rel
			}
			phys := map[string]any{"artifactLocation": map[string]any{"uri": filepath.ToSlash(uri)}}
			if f.Line > 0 {
				phys["region"] = map[string]any{"startLine": f.Line}
			}
			msg := rep.Name + ": " + f.Title
			if f.Evidence != "" {
				msg += " — " + f.Evidence
			}
			res := map[string]any{"ruleId": f.Rule, "level": sarifLevel[f.Severity],
				"message": map[string]any{"text": msg}, "locations": []any{map[string]any{"physicalLocation": phys}},
				"properties": map[string]any{"skill": rep.Name, "severity": f.Severity.String(), "occurrences": f.Occurrences}}
			if rep.Review != nil {
				res["baselineState"] = map[bool]string{true: "new", false: "unchanged"}[f.New]
			}
			results = append(results, res)
		}
	}
	var list []map[string]any
	for id, r := range rules {
		r["properties"].(map[string]any)["security-severity"] = strconv.FormatFloat(sev[id], 'f', 1, 64)
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i]["id"].(string) < list[j]["id"].(string) })
	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{"name": "skillk9", "version": version,
				"informationUri": "https://agentskills.io/specification", "rules": list}},
			"results": results,
		}},
	}
}
