package sensor

import (
	"bufio"
	"os"
	"regexp"
	"runtime"
	"strings"
)

var urlPattern = regexp.MustCompile(`https?://[^\s"'<>\x00]+`)

// DownloadOrigin returns the web address a file was downloaded from, when
// the operating system or browser recorded one: the Zone.Identifier stream
// on Windows, the "where from" attribute on macOS, and the origin attribute
// browsers set on Linux.
func DownloadOrigin(path string) string {
	switch runtime.GOOS {
	case "windows":
		f, err := os.Open(path + ":Zone.Identifier")
		if err != nil {
			return ""
		}
		defer f.Close()
		var referrer string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if v, ok := strings.CutPrefix(line, "HostUrl="); ok && strings.HasPrefix(v, "http") {
				return v
			}
			if v, ok := strings.CutPrefix(line, "ReferrerUrl="); ok {
				referrer = v
			}
		}
		return referrer
	default:
		for _, attr := range []string{"com.apple.metadata:kMDItemWhereFroms", "user.xdg.origin.url", "user.xdg.referrer.url"} {
			if v := getxattr(path, attr); v != "" {
				if m := urlPattern.FindString(v); m != "" {
					return m
				}
			}
		}
	}
	return ""
}
