package main

import "testing"

func TestUpdateVersion(t *testing.T){
	for _,c:=range []struct{v string; newer,bad bool}{
		{"0.2.3",true,false},{"0.2.2",false,false},{"0.2.1",false,false},{"0.10.0",true,false},{"1.0.0",true,false},{"0.2.3-beta",false,true},{"../0.2.3",false,true},{"0.02.3",false,true},
	}{
		got,e:=isNewerVersion(c.v,"0.2.2")
		if got!=c.newer||(e!=nil)!=c.bad{t.Errorf("%s: %v %v",c.v,got,e)}
	}
}
