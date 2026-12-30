package sensor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Autorun kinds produced by the AI and browser sensors.
const (
	KindExtension = "browser-extension"
	KindAITool    = "ai-tool"  // an MCP server or similar capability given to an AI assistant
	KindAIModel   = "ai-model" // a local AI model on disk
)

// configDirs returns the per-user application data folders for this OS.
func configDirs(home string) (config, data string) {
	switch runtime.GOOS {
	case "windows":
		return os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")
	case "darwin":
		lib := filepath.Join(home, "Library", "Application Support")
		return lib, lib
	default:
		return filepath.Join(home, ".config"), filepath.Join(home, ".local", "share")
	}
}

// mcpConfigFiles lists where AI assistants keep their MCP server lists.
func mcpConfigFiles(home string) []string {
	cfg, _ := configDirs(home)
	return []string{
		filepath.Join(cfg, "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(home, ".cursor", "mcp.json"),
		filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		filepath.Join(home, ".gemini", "settings.json"),
		filepath.Join(cfg, "Code", "User", "mcp.json"),
		filepath.Join(cfg, "Code", "User", "settings.json"),
		filepath.Join(home, ".continue", "config.json"),
		filepath.Join(cfg, "zed", "settings.json"),
	}
}

// AIConfigFiles are AI assistant configs watched for changes.
// Only dedicated MCP files are hashed; general settings files change too
// often and are covered by the MCP server entries instead.
func AIConfigFiles() []string {
	home, _ := os.UserHomeDir()
	var out []string
	for _, f := range mcpConfigFiles(home) {
		b := strings.ToLower(filepath.Base(f))
		if strings.Contains(b, "mcp") || strings.Contains(b, "claude_desktop") {
			out = append(out, f)
		}
	}
	return out
}

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Env     map[string]string `json:"env"`
}

// aiTools reads MCP server entries from AI assistant configs. Each server
// is a capability an AI assistant can use: read files, run commands, call
// the network.
func aiTools(home string) []Autorun {
	var out []Autorun
	for _, path := range mcpConfigFiles(home) {
		b, err := os.ReadFile(path)
		if err != nil || len(b) > 8<<20 {
			continue
		}
		var doc map[string]json.RawMessage
		if json.Unmarshal(b, &doc) != nil {
			continue
		}
		servers := map[string]mcpServer{}
		for _, key := range []string{"mcpServers", "servers", "context_servers"} {
			if raw, ok := doc[key]; ok {
				var m map[string]mcpServer
				if json.Unmarshal(raw, &m) == nil {
					for k, v := range m {
						servers[k] = v
					}
				}
			}
		}
		if raw, ok := doc["mcp"]; ok { // VS Code style: {"mcp": {"servers": {...}}}
			var inner struct {
				Servers map[string]mcpServer `json:"servers"`
			}
			if json.Unmarshal(raw, &inner) == nil {
				for k, v := range inner.Servers {
					servers[k] = v
				}
			}
		}
		if raw, ok := doc["projects"]; ok { // Claude Code keeps servers per project
			var projects map[string]struct {
				MCPServers map[string]mcpServer `json:"mcpServers"`
			}
			if json.Unmarshal(raw, &projects) == nil {
				for _, p := range projects {
					for k, v := range p.MCPServers {
						servers[k] = v
					}
				}
			}
		}
		names := make([]string, 0, len(servers))
		for k := range servers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			s := servers[name]
			cmd := strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))
			if cmd == "" {
				cmd = s.URL
			}
			out = append(out, Autorun{Kind: KindAITool, Name: name, Command: clip(cmd, 400), Source: path})
		}
	}
	return out
}

// Browser profiles that use the Chromium extension layout.
func chromiumRoots(home string) map[string]string {
	cfg, data := configDirs(home)
	switch runtime.GOOS {
	case "windows":
		return map[string]string{
			"Chrome": filepath.Join(data, "Google", "Chrome", "User Data"),
			"Edge":   filepath.Join(data, "Microsoft", "Edge", "User Data"),
			"Brave":  filepath.Join(data, "BraveSoftware", "Brave-Browser", "User Data"),
			"Opera":  filepath.Join(cfg, "Opera Software", "Opera Stable"),
		}
	case "darwin":
		return map[string]string{
			"Chrome": filepath.Join(cfg, "Google", "Chrome"),
			"Edge":   filepath.Join(cfg, "Microsoft Edge"),
			"Brave":  filepath.Join(cfg, "BraveSoftware", "Brave-Browser"),
			"Arc":    filepath.Join(cfg, "Arc", "User Data"),
		}
	default:
		return map[string]string{
			"Chrome":   filepath.Join(cfg, "google-chrome"),
			"Chromium": filepath.Join(cfg, "chromium"),
			"Edge":     filepath.Join(cfg, "microsoft-edge"),
			"Brave":    filepath.Join(cfg, "BraveSoftware", "Brave-Browser"),
		}
	}
}

type extManifest struct {
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	UpdateURL       string   `json:"update_url"`
	Permissions     []any    `json:"permissions"`
	HostPermissions []string `json:"host_permissions"`
	ContentScripts  []struct {
		Matches []string `json:"matches"`
	} `json:"content_scripts"`
	DefaultLocale string `json:"default_locale"`
}

// extensions lists installed browser extensions. Command holds the
// extension id, where it was installed from and its permissions, so a
// change in permissions shows up as a changed entry.
func extensions(home string) []Autorun {
	var out []Autorun
	for browser, root := range chromiumRoots(home) {
		profiles, _ := filepath.Glob(filepath.Join(root, "*", "Extensions"))
		if st, err := os.Stat(filepath.Join(root, "Extensions")); err == nil && st.IsDir() {
			profiles = append(profiles, filepath.Join(root, "Extensions"))
		}
		for _, extDir := range profiles {
			ids, _ := os.ReadDir(extDir)
			for _, id := range ids {
				if !id.IsDir() || len(id.Name()) != 32 {
					continue
				}
				versions, _ := filepath.Glob(filepath.Join(extDir, id.Name(), "*", "manifest.json"))
				if len(versions) == 0 {
					continue
				}
				sort.Strings(versions)
				m, ok := readManifest(versions[len(versions)-1])
				if !ok {
					continue
				}
				out = append(out, Autorun{
					Kind:    KindExtension,
					Name:    m.Name + " (" + browser + ")",
					Command: extCommand(id.Name(), m),
					Source:  filepath.Join(extDir, id.Name()),
				})
			}
		}
	}
	out = append(out, firefoxExtensions(home)...)
	return out
}

func readManifest(path string) (extManifest, bool) {
	var m extManifest
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &m) != nil {
		return m, false
	}
	if strings.HasPrefix(m.Name, "__MSG_") {
		m.Name = localizedName(filepath.Dir(path), m.Name, m.DefaultLocale)
	}
	return m, true
}

func localizedName(dir, key, locale string) string {
	key = strings.TrimSuffix(strings.TrimPrefix(key, "__MSG_"), "__")
	for _, loc := range []string{locale, "en", "en_US"} {
		if loc == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, "_locales", loc, "messages.json"))
		if err != nil {
			continue
		}
		var msgs map[string]struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &msgs) != nil {
			continue
		}
		for k, v := range msgs {
			if strings.EqualFold(k, key) {
				return v.Message
			}
		}
	}
	return key
}

func extCommand(id string, m extManifest) string {
	var perms []string
	for _, p := range m.Permissions {
		if s, ok := p.(string); ok {
			perms = append(perms, s)
		}
	}
	perms = append(perms, m.HostPermissions...)
	for _, cs := range m.ContentScripts {
		perms = append(perms, cs.Matches...)
	}
	sort.Strings(perms)
	perms = dedupe(perms)
	store := "store"
	if m.UpdateURL == "" {
		store = "sideloaded"
	} else if !strings.Contains(m.UpdateURL, "google.com") && !strings.Contains(m.UpdateURL, "microsoft.com") {
		store = "external"
	}
	return clip("id="+id+" from="+store+" perms="+strings.Join(perms, ","), 600)
}

func firefoxExtensions(home string) []Autorun {
	cfg, _ := configDirs(home)
	var roots []string
	switch runtime.GOOS {
	case "windows":
		roots = []string{filepath.Join(cfg, "Mozilla", "Firefox", "Profiles")}
	case "darwin":
		roots = []string{filepath.Join(cfg, "Firefox", "Profiles")}
	default:
		roots = []string{filepath.Join(home, ".mozilla", "firefox"), filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox")}
	}
	var out []Autorun
	for _, root := range roots {
		files, _ := filepath.Glob(filepath.Join(root, "*", "extensions.json"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			var doc struct {
				Addons []struct {
					ID            string `json:"id"`
					Type          string `json:"type"`
					Location      string `json:"location"`
					Active        bool   `json:"active"`
					DefaultLocale struct {
						Name string `json:"name"`
					} `json:"defaultLocale"`
					UserPermissions struct {
						Permissions []string `json:"permissions"`
						Origins     []string `json:"origins"`
					} `json:"userPermissions"`
				} `json:"addons"`
			}
			if json.Unmarshal(b, &doc) != nil {
				continue
			}
			for _, a := range doc.Addons {
				if a.Type != "extension" || a.Location == "app-builtin" || a.Location == "app-system-defaults" {
					continue
				}
				perms := append(append([]string{}, a.UserPermissions.Permissions...), a.UserPermissions.Origins...)
				sort.Strings(perms)
				out = append(out, Autorun{Kind: KindExtension, Name: a.DefaultLocale.Name + " (Firefox)",
					Command: clip("id="+a.ID+" from="+a.Location+" perms="+strings.Join(perms, ","), 600), Source: f + "#" + a.ID})
			}
		}
	}
	return out
}

// modelDirs are where local AI runtimes keep downloaded models.
func modelDirs(home string) []string {
	_, data := configDirs(home)
	dirs := []string{
		filepath.Join(home, ".ollama", "models", "manifests"),
		filepath.Join(home, ".lmstudio", "models"),
		filepath.Join(home, ".cache", "lm-studio", "models"),
		filepath.Join(home, ".cache", "huggingface", "hub"),
		filepath.Join(home, ".cache", "gpt4all"),
		filepath.Join(home, "models"),
		filepath.Join(home, "Downloads"),
		filepath.Join(data, "nomic.ai", "GPT4All"),
		"/usr/share/ollama/.ollama/models/manifests",
	}
	if runtime.GOOS == "windows" {
		dirs = append(dirs, filepath.Join(os.Getenv("USERPROFILE"), ".ollama", "models", "manifests"))
	}
	return dirs
}

var modelExt = map[string]bool{".gguf": true, ".ggml": true, ".safetensors": true, ".llamafile": true}

// aiModels lists local AI models: Ollama manifests, Hugging Face caches and
// model files. The name is what users see in their runtime.
func aiModels(home string) []Autorun {
	var out []Autorun
	seen := map[string]bool{}
	add := func(name, path string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, Autorun{Kind: KindAIModel, Name: clip(name, 160), Command: path, Source: path})
	}
	for _, dir := range modelDirs(home) {
		if strings.HasSuffix(dir, "manifests") {
			// registry/namespace/model/tag
			tags, _ := filepath.Glob(filepath.Join(dir, "*", "*", "*", "*"))
			for _, t := range tags {
				parts := strings.Split(filepath.ToSlash(t), "/")
				n := len(parts)
				name := parts[n-2] + ":" + parts[n-1]
				if ns := parts[n-3]; ns != "library" {
					name = ns + "/" + name
				}
				add(name, t)
			}
			continue
		}
		if strings.HasSuffix(dir, filepath.Join(".cache", "huggingface", "hub")) {
			repos, _ := filepath.Glob(filepath.Join(dir, "models--*"))
			for _, r := range repos {
				add(strings.ReplaceAll(strings.TrimPrefix(filepath.Base(r), "models--"), "--", "/"), r)
			}
			continue
		}
		walkLimited(dir, 3, 4000, func(path string, info os.FileInfo) {
			if !info.IsDir() && modelExt[strings.ToLower(filepath.Ext(path))] && info.Size() > 50<<20 {
				add(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)), path)
			}
		})
	}
	return out
}

// walkLimited visits files under root up to depth levels and at most max
// entries, skipping hidden folders and symlinks.
func walkLimited(root string, depth, max int, fn func(string, os.FileInfo)) {
	count := 0
	var walk func(string, int)
	walk = func(dir string, d int) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if count >= max {
				return
			}
			count++
			p := filepath.Join(dir, e.Name())
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			if e.IsDir() {
				if d < depth && !strings.HasPrefix(e.Name(), ".") && e.Name() != "node_modules" {
					walk(p, d+1)
				}
				continue
			}
			fn(p, info)
		}
	}
	walk(root, 1)
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
