package main
import "testing"
func TestContiguousSegments(t *testing.T){
 c:=collector{flows:map[string]*stream{}}
 b:=[]byte{22,3,3,0,4,1,0,0,0}
 c.feed("a",100,b[:3],false)
 c.feed("a",103,b[3:],false)
 if len(c.out)!=1{t.Fatalf("expected one indicator: %v",c.out)}
 c.feed("a",103,b[3:],false)
 if len(c.out)!=1{t.Fatal("duplicate")}
}
func TestGap(t *testing.T){
 c:=collector{flows:map[string]*stream{}}
 c.feed("a",100,[]byte{22,3,3},false)
 c.feed("a",105,[]byte{0,4,1,0,0,0},false)
 if len(c.out)!=0{t.Fatal("gap must not produce evidence")}
}

func TestOutOfOrder(t *testing.T){
 c:=collector{flows:map[string]*stream{}}
 b:=[]byte{22,3,3,0,4,1,0,0,0}
 c.feed("a",100,b[:2],true)
 c.feed("a",105,b[5:],false)
 c.feed("a",102,b[2:5],false)
 if len(c.out)!=1{t.Fatalf("expected one indicator: %v",c.out)}
}
