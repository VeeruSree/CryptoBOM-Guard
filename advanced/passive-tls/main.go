package main

import (
 "encoding/binary"
 "encoding/json"
 "fmt"
 "os"
 "github.com/google/gopacket"
 "github.com/google/gopacket/layers"
 "github.com/google/gopacket/pcap"
)

type Evidence struct {
 RecordVersion string `json:"record_version"`
 Handshake string `json:"handshake"`
}
func inspect(b []byte) []Evidence {
 out := []Evidence{}
 for len(b)>=5 {
  n:=int(binary.BigEndian.Uint16(b[3:5]))
  if n>len(b)-5 || b[1]!=3 || b[2]>4 { break }
  if b[0]==22 && n>=4 {
   h:=b[5:5+n]
   size:=int(h[1])<<16|int(h[2])<<8|int(h[3])
   if size<=len(h)-4 {
    name:=""
    if h[0]==1 {name="client_hello"} else if h[0]==2 {name="server_hello"}
    if name!="" {out=append(out,Evidence{fmt.Sprintf("0x%02x%02x",b[1],b[2]),name})}
   }
  }
  b=b[5+n:]
 }
 return out
}
func scan(path string) ([]Evidence,error) {
 h,e:=pcap.OpenOffline(path); if e!=nil{return nil,e}; defer h.Close()
 source:=gopacket.NewPacketSource(h,h.LinkType())
 out:=[]Evidence{}
 for p:=range source.Packets() {
  if l:=p.Layer(layers.LayerTypeTCP); l!=nil {
   out=append(out,inspect(l.(*layers.TCP).Payload)...)
  }
 }
 return out,nil
}
func main(){
 if len(os.Args)!=2 {fmt.Fprintln(os.Stderr,"usage: passivetls FILE.pcap");os.Exit(2)}
 out,e:=scan(os.Args[1]);if e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}
 if e=json.NewEncoder(os.Stdout).Encode(out);e!=nil{os.Exit(1)}
}
