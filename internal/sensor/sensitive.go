package sensor

import (
	"path/filepath"
	"regexp"
	"strings"
)

// sensitivePattern matches files that hold passwords, session cookies,
// crypto wallets or keys. Infostealers and AI agents gone rogue go after
// exactly these.
var sensitivePattern = regexp.MustCompile(`(?i)(` +
	`[/\\](login data|cookies|web data|local state)$|` + // Chromium passwords, cookies, card data, master key
	`[/\\]logins\.json$|[/\\]key4\.db$|[/\\]cookies\.sqlite$|` + // Firefox
	`[/\\]local extension settings[/\\](nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|egjidjbpglichdcondbcbdnbeeppgdph|acmacodkjbdgmoleebolmdjonilkdbch)|` + // wallet extension vaults
	`wallet\.dat$|[/\\]\.electrum[/\\]wallets|[/\\]exodus[/\\]exodus\.wallet|[/\\]atomic[/\\]local storage|` +
	`[/\\]\.config[/\\]solana[/\\]id\.json$|[/\\]keystore[/\\]utc--|` +
	`[/\\]telegram desktop[/\\]tdata|[/\\]discord[/\\]local storage[/\\]leveldb|` +
	`[/\\]\.ssh[/\\]id_[a-z0-9]+$|[/\\]\.aws[/\\]credentials$|[/\\]\.config[/\\]gcloud[/\\]|[/\\]\.kube[/\\]config$|` +
	`[/\\]\.password-store[/\\]|\.kdbx$|[/\\]1password[/\\].*\.sqlite` +
	`)`)

// IsSensitive reports whether a path is a credential, wallet or key store.
func IsSensitive(path string) bool { return sensitivePattern.MatchString(path) }

// sensitiveOwners are programs expected to open those files.
var sensitiveOwners = regexp.MustCompile(`(?i)^(chrome|chromium|google-chrome|msedge|brave|brave-browser|opera|vivaldi|arc|firefox|firefox-bin|librewolf|exodus|electrum|atomic.*|telegram.*|discord.*|ssh|ssh-agent|sshd|gpg-agent|keepassxc?|1password|bitwarden|aws|gcloud|kubectl|git|code|cursor|sublime_text|vim|nvim|nano|mamochi.*)(\.exe)?$`)

// ExpectedOwner reports whether a program normally opens credential files.
func ExpectedOwner(exe string) bool {
	return sensitiveOwners.MatchString(strings.TrimSuffix(filepath.Base(exe), " (deleted)"))
}
