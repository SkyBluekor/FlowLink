package main

import "testing"

func TestSwitchPolicyExplicitGamesOnly(t *testing.T){
	r:=switchRules{}
	for _,name:=range []string{"efriendplus.exe","stocks.exe","stockscope.exe","unknown.exe","chrome.exe","explorer.exe",""}{
		if r.protected(name){t.Fatalf("ordinary app %q blocked",name)}
	}
	if switchPolicyReason(0,"LOSTARK.EXE",r)!="game"{t.Fatal("known game")}
	r.Blocked=" stock.exe , TERMINAL.EXE "
	if switchPolicyReason(0,"terminal.exe",r)!="custom"{t.Fatal("legacy custom app")}
	if r.protected("otherterminal.exe"){t.Fatal("substring matched")}
	if switchPolicyReason(1,"lostark.exe",r)!="free"||switchPolicyReason(2,"chrome.exe",r)!="fixed"{t.Fatal("mode")}
}

func TestExplicitOverrideAndReset(t *testing.T){
	r:=switchRules{Blocked:"legacy.exe,lostark.exe"}
	var ok bool
	r,ok=r.withRule("LOSTARK.EXE","allow")
	if !ok||r.protected("lostark.exe")||r.smartReason("lostark.exe")!="allow_override"||r.Blocked!="legacy.exe"{t.Fatalf("allow built-in: %+v",r)}
	r,ok=r.withRule("lostark.exe","default")
	if !ok||!r.protected("lostark.exe")||r.smartReason("lostark.exe")!="game"{t.Fatal("restore built-in")}
	r,ok=r.withRule(`C:\Games\Eplus Friend.exe`,"block")
	if !ok||!r.protected("eplus friend.exe"){t.Fatal("block chosen exe")}
	r,_=r.withRule("eplus friend.exe","allow")
	if r.protected("EPLUS FRIEND.EXE")||appNameSet(r.Blocked)["eplus friend.exe"]{t.Fatal("allow must replace block")}
	r,_=r.withRule("eplus friend.exe","default")
	if r.smartReason("eplus friend.exe")!=""{t.Fatal("ordinary app reset should remove override")}
	if _,ok=r.withRule("not-an-exe","allow");ok{t.Fatal("invalid name")}
	// Legacy conflicts must never surprise the user: explicit allow wins.
	r=switchRules{Blocked:"lostark.exe",Allowed:"LOSTARK.EXE"}
	if r.protected("lostark.exe"){t.Fatal("allow precedence")}
}

func TestPolicyListIncludesDefaultsAndOverrides(t *testing.T){
	r:=switchRules{Blocked:"mygame.exe",Allowed:"lostark.exe,efriendplus.exe"}
	got:=map[string]string{}
	for _,entry:=range r.entries(){if _,exists:=got[entry.Name];exists{t.Fatal("duplicated policy entry")};got[entry.Name]=entry.Reason}
	if got["lostark.exe"]!="allow_override"||got["cs2.exe"]!="game"||got["mygame.exe"]!="custom"||got["efriendplus.exe"]!="allow_override"{t.Fatalf("policy list: %+v",got)}
}
