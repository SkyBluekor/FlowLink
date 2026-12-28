package main

import (
	"sort"
	"strings"
)

var knownGames = map[string]bool{"lostark.exe": true, "league of legends.exe": true, "valorant-win64-shipping.exe": true, "cs2.exe": true, "overwatch.exe": true, "fortniteclient-win64-shipping.exe": true, "r5apex.exe": true, "tslgame.exe": true, "diablo iv.exe": true, "pathofexile.exe": true, "pathofexile_x64.exe": true, "pathofexilesteam.exe": true, "pathofexile2.exe": true, "pathofexile2steam.exe": true, "eldenring.exe": true, "gta5.exe": true, "minecraft.windows.exe": true, "robloxplayerbeta.exe": true}


type switchRules struct { Blocked, Allowed string }
type appPolicyEntry struct { Name, Reason string }

func normalizeExeName(s string) string {
	s=strings.TrimSpace(s)
	if i:=strings.LastIndexAny(s,"\\/");i>=0{s=s[i+1:]}
	s=strings.ToLower(strings.TrimSpace(s))
	if !strings.HasSuffix(s,".exe") || len(s)<=4 || strings.ContainsAny(s,",\x00\r\n") {return ""}
	return s
}

func appNameSet(csv string) map[string]bool {
	out:=map[string]bool{}
	for _,s:=range strings.Split(csv,","){if name:=normalizeExeName(s);name!=""{out[name]=true}}
	return out
}
func appNamesCSV(names map[string]bool) string {
	out:=make([]string,0,len(names))
	for name:=range names{out=append(out,name)}
	sort.Strings(out)
	return strings.Join(out,",")
}

func (r switchRules) smartReason(name string) string {
	name=normalizeExeName(name)
	if name==""{return ""}
	// Explicit allow wins even over built-in games and legacy custom blocks.
	if appNameSet(r.Allowed)[name]{return "allow_override"}
	if appNameSet(r.Blocked)[name]{return "custom"}
	if knownGames[name]{return "game"}
	return ""
}
func (r switchRules) protected(name string) bool {
	reason:=r.smartReason(name)
	return reason=="game"||reason=="custom"
}
func switchPolicyReason(mode int32,name string,r switchRules) string {
	switch mode{case 2:return "fixed";case 0:return r.smartReason(name)}
	return "free"
}

// One rule per executable. Default removes the explicit rule; built-in game
// protection remains unless the user explicitly chooses Allow.
func (r switchRules) withRule(name,rule string) (switchRules,bool) {
	name=normalizeExeName(name)
	if name=="" || (rule!="allow"&&rule!="block"&&rule!="default"){return r,false}
	block,allow:=appNameSet(r.Blocked),appNameSet(r.Allowed)
	delete(block,name);delete(allow,name)
	if rule=="block"{block[name]=true}
	if rule=="allow"{allow[name]=true}
	return switchRules{Blocked:appNamesCSV(block),Allowed:appNamesCSV(allow)},true
}
func (r switchRules) entries() []appPolicyEntry {
	names:=map[string]bool{}
	for name:=range knownGames{names[name]=true}
	for name:=range appNameSet(r.Blocked){names[name]=true}
	for name:=range appNameSet(r.Allowed){names[name]=true}
	out:=make([]appPolicyEntry,0,len(names))
	for name:=range names{out=append(out,appPolicyEntry{Name:name,Reason:r.smartReason(name)})}
	sort.Slice(out,func(i,j int)bool{return out[i].Name<out[j].Name})
	return out
}
