package main

import "time"

// A probe result is a routing hint, never permission to inject.
func foregroundProbeAccepted(accepted bool, surface uint32, sameWindow, sameConnection bool) bool {
	return accepted && surface == 1 && sameWindow && sameConnection
}

// Only release an input already held before the probe. Never replay a down,
// wheel, unpaired up, or deferred paste from an unconfirmed foreground.
func discardUnconfirmedInput(received, confirmed time.Time, discrete, heldRelease bool) bool {
	return discrete && !heldRelease && !confirmed.IsZero() && !received.After(confirmed)
}

const blockedForegroundRetryInterval = 250*time.Millisecond

// Only re-query a previously blocked route. Normal and authorized routes keep
// their original caching behavior. The result never grants new permissions.
func retryBlockedForeground(blocked bool, last, now time.Time) bool {
	return blocked && (last.IsZero() || now.Sub(last)>=blockedForegroundRetryInterval)
}
