package main

import (
	"testing"
	"time"
)
func TestForegroundProbeAcceptance(t *testing.T) {
	for _,c:=range []struct{accepted bool; surface uint32; sameWindow,sameConnection,want bool}{
		{true,1,true,true,true},
		{false,1,true,true,false},
		{true,2,true,true,false},
		{true,3,true,true,false},
		{true,1,false,true,false},
		{true,1,true,false,false},
	} {
		if got:=foregroundProbeAccepted(c.accepted,c.surface,c.sameWindow,c.sameConnection);got!=c.want {t.Errorf("%+v: %v",c,got)}
	}
}
func TestDiscardUnconfirmedInput(t *testing.T) {
	end:=time.Now()
	for _,c:=range []struct{when time.Time; discrete,held,want bool}{
		{end.Add(-time.Millisecond),true,false,true},
		{end,true,false,true},
		{end.Add(time.Millisecond),true,false,false},
		{end.Add(-time.Millisecond),true,true,false},
		{end.Add(-time.Millisecond),false,false,false},
	} {
		if got:=discardUnconfirmedInput(c.when,end,c.discrete,c.held);got!=c.want {t.Errorf("%+v: %v",c,got)}
	}
}

func TestBlockedForegroundRetry(t *testing.T) {
	now:=time.Now()
	if retryBlockedForeground(false,time.Time{},now){t.Fatal("ordinary route should remain cached")}
	if !retryBlockedForeground(true,time.Time{},now){t.Fatal("missing timestamp")}
	if retryBlockedForeground(true,now,now.Add(249*time.Millisecond)){t.Fatal("unbounded retry")}
	if !retryBlockedForeground(true,now,now.Add(250*time.Millisecond)){t.Fatal("blocked route never rechecked")}
}
