package detect

import (
	"strings"

	"github.com/hernalfelix/mamochi/internal/baseline"
)

// Label is a short, anonymous name for what kind of threat a finding is. It
// never contains program names, paths or anything else from the device, so
// it is safe to share for collective statistics.
func Label(f Finding) string {
	if f.Category != "" {
		return titleCase(f.Category)
	}
	why := strings.Join(f.Why, " ")
	switch f.Change.Kind {
	case baseline.NewDownload:
		if strings.Contains(why, "document extension") {
			return "Disguised download"
		}
		if strings.Contains(why, "collective") {
			return "Known malicious file"
		}
		return "New executable download"
	case baseline.NewAutorun, baseline.ChangedAutorun:
		if strings.Contains(why, "download or hide code") {
			return "Malicious persistence"
		}
		return "Startup persistence"
	case baseline.ChangedFile:
		return "System file tampering"
	case baseline.NewListener:
		if strings.Contains(why, "remote-debugging") {
			return "Remote debugging port"
		}
		if strings.Contains(why, "model server") || strings.Contains(why, "AI model") {
			return "Exposed AI model server"
		}
		return "New open port"
	case baseline.NewAIEgress:
		return "Unknown AI API traffic"
	case baseline.ChangedProgram:
		return "Program tampering"
	case baseline.NewProgram:
		switch {
		case strings.Contains(why, "collective"):
			return "Known malicious file"
		case strings.Contains(why, "download or hide code"):
			return "Suspicious command line"
		case strings.Contains(why, "temporary or download folder"):
			return "Program in temp folder"
		case strings.Contains(why, "deleted"):
			return "Fileless program"
		}
		return "New program"
	}
	return "Other"
}

func titleCase(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		if w == "AI" || w == "LLM" {
			continue
		}
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}
