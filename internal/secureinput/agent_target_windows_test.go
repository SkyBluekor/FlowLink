//go:build windows && amd64

package secureinput

import "testing"

func TestMouseTargetRequiresDefaultDesktopAndElevatedAppConsent(t *testing.T) {
	request := Request{Kind: KindMouseTarget, Flags: 0x0002, AllowedScopes: 1}
	if surface := authorizedSurface("Winlogon", request); surface != 0 {
		t.Fatalf("targeted mouse request reached the secure desktop: %d", surface)
	}
	request.AllowedScopes = 6 // UAC and lock screen only
	if surface := authorizedSurface("Default", request); surface != 0 {
		t.Fatalf("targeted mouse request lacked elevated-app consent: %d", surface)
	}
}
