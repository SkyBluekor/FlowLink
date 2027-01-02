//go:build windows && amd64

package secureinput

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServiceModeApp(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ProgramFiles", root)
	dir := filepath.Join(root, "FlowLink")
	if err := os.Mkdir(dir, 0700); err != nil { t.Fatal(err) }
	app := filepath.Join(dir, "FlowLink.exe")
	helper := filepath.Join(dir, "FlowLinkService.exe")
	if err := os.WriteFile(app, nil, 0600); err != nil { t.Fatal(err) }
	if IsServiceModeApp(app) { t.Fatal("missing companion service was accepted") }
	if err := os.WriteFile(helper, nil, 0600); err != nil { t.Fatal(err) }
	if !IsServiceModeApp(app) { t.Fatal("machine installation not recognized") }
	if IsServiceModeApp(helper) { t.Fatal("helper accepted as app") }
	other := filepath.Join(root, "Other")
	if err := os.Mkdir(other, 0700); err != nil { t.Fatal(err) }
	for _, name := range []string{"FlowLink.exe", "FlowLinkService.exe"} {
		if err := os.WriteFile(filepath.Join(other, name), nil, 0600); err != nil { t.Fatal(err) }
	}
	if IsServiceModeApp(filepath.Join(other, "FlowLink.exe")) { t.Fatal("non-machine installation accepted") }
}
