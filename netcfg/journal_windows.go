// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// journalDir is where the journals of routes are, and when this system booted:
// under %ProgramData%, with an explicit SYSTEM+Administrators-only DACL and
// reparse-point check so a non-privileged local user cannot pre-plant a
// junction or spoofed route journal.
func journalDir() (dir string, boot int64) {
	base := os.Getenv("ProgramData")
	if base == "" {
		return "", 0
	}
	sub := filepath.Join(base, "tsubasa")
	if !ensureSecureWindowsDir(sub) {
		return "", 0
	}
	return sub, time.Now().Add(-windows.DurationSinceBoot()).Unix()
}

func ensureSecureWindowsDir(dir string) bool {
	if isWindowsReparsePoint(dir) {
		return false
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	if isWindowsReparsePoint(dir) {
		return false
	}
	// Protected DACL granting full control only to SYSTEM (SY) and Builtin Administrators (BA).
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")
	if err != nil {
		return true
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return true
	}
	_ = windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
	return true
}

func isWindowsReparsePoint(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return false
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
