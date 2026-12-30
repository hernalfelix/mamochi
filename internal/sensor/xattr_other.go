//go:build !linux && !darwin

package sensor

func getxattr(string, string) string { return "" }
