package main

import (
 "encoding/binary"
 "encoding/json"
 "fmt"
 "os"
 "time"
 "io"
 "errors"
 "strconv"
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
type stream struct { next uint32; buf []byte; pending map[uint32][]byte; queued int }
type collector struct { flows map[string]*stream; out []Evidence }
func (c *collector) feed(key string, seq uint32, payload []byte, reset bool) {
 if reset {delete(c.flows,key);if len(c.flows)<1024{c.flows[key]=&stream{next:seq}}}
 if len(payload)==0{return}
 st:=c.flows[key]
 if st==nil {
  if len(c.flows)>=1024{return}
  st=&stream{next:seq};c.flows[key]=st
 }
 // Bounded out-of-order queue.
 delta:=int32(seq-st.next)
 if delta>0 {
  if delta>65536 || st.queued+len(payload)>65536 || len(st.pending)>=128 {delete(c.flows,key);return}
  if st.pending==nil{st.pending=map[uint32][]byte{}}
  if _,ok:=st.pending[seq];!ok{st.pending[seq]=append([]byte(nil),payload...);st.queued+=len(payload)}
  return
 }
 if delta<0 {skip:=int(-int64(delta));if skip>=len(payload){return};payload=payload[skip:]}
 if len(st.buf)+len(payload)>65536 {delete(c.flows,key);return}
 st.next+=uint32(len(payload));st.buf=append(st.buf,payload...)
 for len(st.buf)>=5 {
  n:=int(binary.BigEndian.Uint16(st.buf[3:5]))
  if st.buf[1]!=3 || st.buf[2]>4 || n>18432 {delete(c.flows,key);return}
  if len(st.buf)<5+n{break}
  c.out=append(c.out,inspect(st.buf[:5+n])...)
  st.buf=st.buf[5+n:]
 }
 for q,b:=range st.pending {if int32(q-st.next)<=0 {delete(st.pending,q);st.queued-=len(b);c.feed(key,q,b,false);return}}
}
func collect(h *pcap.Handle, duration time.Duration) ([]Evidence,error) {
 c:=collector{flows:map[string]*stream{},out:[]Evidence{}}
 deadline:=time.Now().Add(duration)
 for duration==0 || time.Now().Before(deadline) {
  data,_,err:=h.ReadPacketData()
  if errors.Is(err,io.EOF){break}
  if err==pcap.NextErrorTimeoutExpired{continue}
  if err!=nil{return nil,err}
  p:=gopacket.NewPacket(data,h.LinkType(),gopacket.Default)
  if l:=p.Layer(layers.LayerTypeTCP);l!=nil && p.NetworkLayer()!=nil {
   t:=l.(*layers.TCP)
   key:=p.NetworkLayer().NetworkFlow().String()+"/"+t.TransportFlow().String()
   seq:=t.Seq;if t.SYN{seq++}
   c.feed(key,seq,t.Payload,t.SYN)
   if t.FIN||t.RST{delete(c.flows,key)}
  }
 }
 return c.out,nil
}
func scan(path string) ([]Evidence,error) {
 h,e:=pcap.OpenOffline(path);if e!=nil{return nil,e};defer h.Close()
 return collect(h,0)
}
func main(){
 var out []Evidence;var e error
 if len(os.Args)==2 {out,e=scan(os.Args[1])} else if len(os.Args)==4 && os.Args[1]=="--live" {
  seconds,err:=strconv.Atoi(os.Args[3]);if err!=nil||seconds<1||seconds>60{fmt.Fprintln(os.Stderr,"duration must be 1-60 seconds");os.Exit(2)}
  h,err:=pcap.OpenLive(os.Args[2],65535,false,250*time.Millisecond)
  if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
  defer h.Close()
  if err=h.SetBPFFilter("tcp port 443");err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
  out,e=collect(h,time.Duration(seconds)*time.Second)
 } else {fmt.Fprintln(os.Stderr,"usage: passivetls FILE.pcap or --live INTERFACE SECONDS");os.Exit(2)}
 if e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}
 if e=json.NewEncoder(os.Stdout).Encode(out);e!=nil{os.Exit(1)}
}
