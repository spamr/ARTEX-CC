//go:build !linux

package tools

// LimitExecCaps is a no-op where there are no capability bounding sets.
func LimitExecCaps() error { return nil }

// CanLimitExecCaps is true where there are no capability bounding sets.
func CanLimitExecCaps() bool { return true }
