//go:build !windows || (!amd64 && !arm64)

package visitor

func ensureWintunDLL() error { return nil }

func wintunLoadHint(err error) error { return err }
