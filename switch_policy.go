package main
import "strings"
var knownGames = map[string]bool{"lostark.exe": true, "league of legends.exe": true, "valorant-win64-shipping.exe": true, "cs2.exe": true, "overwatch.exe": true, "fortniteclient-win64-shipping.exe": true, "r5apex.exe": true, "tslgame.exe": true, "diablo iv.exe": true, "pathofexile.exe": true, "pathofexile_x64.exe": true, "pathofexilesteam.exe": true, "pathofexile2.exe": true, "pathofexile2steam.exe": true, "eldenring.exe": true, "gta5.exe": true, "minecraft.windows.exe": true, "robloxplayerbeta.exe": true}

// Window size, maximization and borderlessness are not evidence of gaming.
func smartAppReason(name, custom string) string {
	name=strings.ToLower(strings.TrimSpace(name))
	if name=="" {return ""}
	for _,s:=range strings.Split(custom,","){if strings.EqualFold(strings.TrimSpace(s),name){return "custom"}}
	if knownGames[name]{return "game"}
	return ""
}
func switchPolicyReason(mode int32,name,custom string) string {
	switch mode {case 2:return "fixed";case 0:return smartAppReason(name,custom)}
	return ""
}
