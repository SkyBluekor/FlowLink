package main

import "testing"

func TestOrdinaryDesktop(t *testing.T) {
	for _,tc:=range []struct{name string; readable,want bool}{
		{"Default",true,true},{"default",true,true},{"Default",false,false},
		{"Winlogon",true,false},{"ScreenSaver",true,false},{"",false,false},
		{"other",true,false},
	}{
		if ordinaryDesktop(tc.name,tc.readable)!=tc.want {t.Fatalf("desktop gate mismatch: %q",tc.name)}
	}
}

func TestDesktopAvailabilityFeature(t *testing.T) {
	if peerDesktopUnavailable(desktopFeatureBits(true,false)) {t.Fatal("ordinary desktop paused")}
	if peerDesktopUnavailable(desktopFeatureBits(false,true)) {t.Fatal("consented secure desktop incorrectly advertised as paused")}
	if !peerDesktopUnavailable(desktopFeatureBits(false,false)) {t.Fatal("unavailable desktop not advertised")}
	if peerDesktopUnavailable(featureImageClipboard) {t.Fatal("legacy peer falsely paused")}
	if desktopFeatureBits(false,false)&featureImageClipboard==0 {t.Fatal("image feature lost")}
}

func TestDesktopHandoffAllowed(t *testing.T) {
	for _,tc:=range []struct{local,peerPaused,want bool}{
		{true,false,true},{true,true,false},{false,false,false},{false,true,false},
	}{
		if desktopHandoffAllowed(tc.local,tc.peerPaused)!=tc.want {t.Fatal(tc)}
	}
}
