// Package servicestatus exposes read-only service status. It is not an
// authorization or a signal that privileged input is supported.
package servicestatus

import "strings"

const ServiceName = "FlowLinkService"

type State uint32
const (
	Unavailable State = 0
	Stopped State = 1
	StartPending State = 2
	StopPending State = 3
	Running State = 4
	ContinuePending State = 5
	PausePending State = 6
	Paused State = 7
)

type Snapshot struct {
	State State
	ProcessID uint32
}

func (s Snapshot) HostRunning() bool {
	return s.State==Running && s.ProcessID!=0
}
func (s Snapshot) String() string {
	switch s.State {
	case Stopped: return "stopped"
	case StartPending: return "starting"
	case StopPending: return "stopping"
	case Running:
		if s.HostRunning(){return "running"}
		return "unavailable"
	case ContinuePending: return "resuming"
	case PausePending: return "pausing"
	case Paused: return "paused"
	default: return "unavailable"
	}
}

// RegisteredIdentity is read-only evidence from the local service manager.
// It is not authorization to perform any privileged operation.
type RegisteredIdentity struct {
	Snapshot
	ServiceType uint32
	ConfigType uint32
	BinaryPath string
	Account string
}

// Match the fixed own-process service configuration installed by FlowLink.
// An unquoted path with spaces or a command line with arguments is not accepted.
func (s RegisteredIdentity) MatchesServer(pid uint32, expectedPath string) bool {
	if !s.HostRunning() || pid==0 || s.ProcessID!=pid ||
		s.ServiceType!=0x10 || s.ConfigType!=0x10 || expectedPath=="" {return false}
	if !strings.EqualFold(s.Account,"LocalSystem") && !strings.EqualFold(s.Account,`NT AUTHORITY\SYSTEM`){return false}
	quoted:=`"`+expectedPath+`"`
	return strings.EqualFold(s.BinaryPath,quoted) ||
		(!strings.ContainsAny(expectedPath," \t") && strings.EqualFold(s.BinaryPath,expectedPath))
}
