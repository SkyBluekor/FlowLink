package servicestatus

import "testing"

func TestRegisteredIdentityRejectsMismatches(t *testing.T) {
	path:=`C:\Program Files\FlowLink\FlowLinkService.exe`
	valid:=RegisteredIdentity{Snapshot:Snapshot{State:Running,ProcessID:71},ServiceType:0x10,ConfigType:0x10,BinaryPath:`"`+path+`"`,Account:"LocalSystem"}
	if !valid.MatchesServer(71,path){t.Fatal("registered identity rejected")}
	for _,tc:=range []struct{name string; change func(*RegisteredIdentity); pid uint32}{
		{"wrong pipe PID",func(*RegisteredIdentity){},72},
		{"zero PID",func(*RegisteredIdentity){},0},
		{"stopped",func(s *RegisteredIdentity){s.State=Stopped},71},
		{"shared service",func(s *RegisteredIdentity){s.ServiceType=0x20},71},
		{"wrong configured type",func(s *RegisteredIdentity){s.ConfigType=0x20},71},
		{"wrong account",func(s *RegisteredIdentity){s.Account="LocalService"},71},
		{"wrong path",func(s *RegisteredIdentity){s.BinaryPath=`"C:\Temp\FlowLinkService.exe"`},71},
		{"unquoted path",func(s *RegisteredIdentity){s.BinaryPath=path},71},
		{"extra arguments",func(s *RegisteredIdentity){s.BinaryPath+=` --other`},71},
	}{
		t.Run(tc.name,func(t *testing.T){s:=valid;tc.change(&s);if s.MatchesServer(tc.pid,path){t.Fatal("accepted invalid service identity")}})
	}
}
