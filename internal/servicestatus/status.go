// Package servicestatus exposes read-only service status. It is not an
// authorization or a signal that privileged input is supported.
package servicestatus

const ServiceName = "FlowLinkServicePreview"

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
