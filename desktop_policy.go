package main

import "strings"

// The flag is an availability hint carried in existing ping/pong packets.
// Old peers ignore it. It never grants permission to inject input.
const featureDesktopPaused uint32 = 1 << 1

func ordinaryDesktop(name string, readable bool) bool {
	return readable && strings.EqualFold(name, "Default")
}

func desktopFeatureBits(ready bool) uint32 {
	bits := featureImageClipboard
	if !ready { bits |= featureDesktopPaused }
	return bits
}

func peerDesktopUnavailable(bits uint32) bool {
	return bits & featureDesktopPaused != 0
}

func desktopHandoffAllowed(localReady, peerPaused bool) bool {
	return localReady && !peerPaused
}
