package main
import "testing"
func TestSwitchPolicyExplicitGamesOnly(t *testing.T){
	for _,name:=range []string{"stocks.exe","stockscope.exe","unknown.exe","chrome.exe","explorer.exe",""} {
		if got:=switchPolicyReason(0,name,"");got!=""{t.Fatalf("ordinary app %q blocked: %s",name,got)}
	}
	if switchPolicyReason(0,"LOSTARK.EXE","")!="game"{t.Fatal("known game")}
	if switchPolicyReason(0,"terminal.exe"," stock.exe , TERMINAL.EXE ")!="custom"{t.Fatal("custom app")}
	if switchPolicyReason(0,"otherterminal.exe","terminal.exe")!=""{t.Fatal("substring")}
	if switchPolicyReason(1,"lostark.exe","lostark.exe")!=""||switchPolicyReason(2,"chrome.exe","")!="fixed"{t.Fatal("mode")}
}
