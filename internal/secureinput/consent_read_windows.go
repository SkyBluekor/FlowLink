//go:build windows && amd64

package secureinput

type ConsentFlags struct {Installed bool; ElevatedWindows bool; UAC bool; LockScreen bool}
func ReadConsentFlags()ConsentFlags{
	c,e:=consentFromRegistry()
	if e!=nil{return ConsentFlags{}}
	return ConsentFlags{Installed:c.LocalAdminApproved,ElevatedWindows:c.Scopes&1!=0,UAC:c.Scopes&2!=0,LockScreen:c.Scopes&4!=0}
}
