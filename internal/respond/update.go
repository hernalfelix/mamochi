package respond

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// pkgID is what a package-manager name may look like. Names come from the
// device's own package database and are passed as arguments, never through
// a shell; the check is a second line of defence.
var (
	pkgID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$`)
	winName = regexp.MustCompile(`^[\p{L}\p{N} ._+\-()]{1,128}$`)
)

// UpdatePlan is the command that updates one installed program.
type UpdatePlan struct {
	Steps    [][]string
	NeedRoot bool
}

// PlanUpdate returns how to update a program found by the software
// inventory, or an error when Mamochi cannot do it for this source.
func PlanUpdate(source, id string) (UpdatePlan, error) {
	ok := pkgID.MatchString(id)
	switch source {
	case "dpkg":
		if ok {
			return UpdatePlan{Steps: [][]string{{"apt-get", "update", "-qq"}, {"apt-get", "install", "-y", "-qq", "--only-upgrade", id}}, NeedRoot: true}, nil
		}
	case "rpm":
		if ok {
			return UpdatePlan{Steps: [][]string{{"dnf", "upgrade", "-y", "-q", id}}, NeedRoot: true}, nil
		}
	case "flatpak":
		if ok {
			return UpdatePlan{Steps: [][]string{{"flatpak", "update", "-y", "--noninteractive", id}}}, nil
		}
	case "snap":
		if ok {
			return UpdatePlan{Steps: [][]string{{"snap", "refresh", id}}, NeedRoot: true}, nil
		}
	case "windows":
		if winName.MatchString(id) {
			return UpdatePlan{Steps: [][]string{{"winget", "upgrade", "--name", id, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements"}}}, nil
		}
	default:
		return UpdatePlan{}, fmt.Errorf("this app updates itself: open it and install the latest version")
	}
	return UpdatePlan{}, fmt.Errorf("cannot update %q automatically", id)
}

// Update runs the plan. Without admin rights it explains the one command
// the user needs to run instead of asking for a password.
func Update(source, id string) (string, error) {
	p, err := PlanUpdate(source, id)
	if err != nil {
		return "", err
	}
	if p.NeedRoot && os.Geteuid() != 0 {
		cmds := make([]string, len(p.Steps))
		for i, s := range p.Steps {
			cmds[i] = "sudo " + strings.Join(s, " ")
		}
		return "", fmt.Errorf("this update needs admin rights. Run: %s", strings.Join(cmds, " && "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	for _, s := range p.Steps {
		if _, err := exec.LookPath(s[0]); err != nil {
			return "", fmt.Errorf("%s is not available on this device", s[0])
		}
		c := exec.CommandContext(ctx, s[0], s[1:]...)
		c.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if out, err := c.CombinedOutput(); err != nil {
			return "", fmt.Errorf("update failed: %v: %s", err, tail(string(out), 300))
		}
	}
	return "Updated " + id + ". Restart it to finish.", nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}
