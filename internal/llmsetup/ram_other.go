//go:build !linux && !windows

package llmsetup

func totalRAM() uint64 { return 0 }
