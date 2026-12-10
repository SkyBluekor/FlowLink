package servicestatus

import "testing"

func TestStatusIsAdvisory(t *testing.T) {
	for _,tc:=range []struct{s Snapshot;running bool;label string}{
		{Snapshot{},false,"unavailable"},
		{Snapshot{State:Stopped},false,"stopped"},
		{Snapshot{State:Running},false,"unavailable"},
		{Snapshot{State:Running,ProcessID:123},true,"running"},
		{Snapshot{State:StopPending,ProcessID:123},false,"stopping"},
		{Snapshot{State:Paused,ProcessID:123},false,"paused"},
		{Snapshot{State:99,ProcessID:123},false,"unavailable"},
	}{
		if tc.s.HostRunning()!=tc.running||tc.s.String()!=tc.label {t.Fatal(tc)}
	}
}
