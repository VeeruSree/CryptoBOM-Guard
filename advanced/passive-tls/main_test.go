package main
import (
 "testing"
 "os"
 "path/filepath"
 "net"
 "time"
 "github.com/google/gopacket"
 "github.com/google/gopacket/layers"
 "github.com/google/gopacket/pcapgo"
)
func TestOffline(t *testing.T){
 // Synthetic record framing fixture, not a complete negotiated TLS handshake.
 payload:=[]byte{22,3,3,0,4,1,0,0,0}
 eth:=&layers.Ethernet{SrcMAC:net.HardwareAddr{0,1,2,3,4,5},DstMAC:net.HardwareAddr{6,7,8,9,10,11},EthernetType:layers.EthernetTypeIPv4}
 ip:=&layers.IPv4{Version:4,IHL:5,TTL:64,Protocol:layers.IPProtocolTCP,SrcIP:net.IPv4(192,0,2,1),DstIP:net.IPv4(192,0,2,2)}
 tcp:=&layers.TCP{SrcPort:12345,DstPort:443,ACK:true}
 tcp.SetNetworkLayerForChecksum(ip)
 buf:=gopacket.NewSerializeBuffer()
 if e:=gopacket.SerializeLayers(buf,gopacket.SerializeOptions{FixLengths:true,ComputeChecksums:true},eth,ip,tcp,gopacket.Payload(payload));e!=nil{t.Fatal(e)}
 path:=filepath.Join(t.TempDir(),"fixture.pcap")
 if target:=os.Getenv("PCAP_FIXTURE");target!=""{path=target}
 f,e:=os.Create(path);if e!=nil{t.Fatal(e)}
 w:=pcapgo.NewWriter(f)
 if e=w.WriteFileHeader(65535,layers.LinkTypeEthernet);e!=nil{t.Fatal(e)}
 if e=w.WritePacket(gopacket.CaptureInfo{Timestamp:time.Now(),CaptureLength:len(buf.Bytes()),Length:len(buf.Bytes())},buf.Bytes());e!=nil{t.Fatal(e)}
 f.Close()
 got,e:=scan(path);if e!=nil||len(got)!=1||got[0].Handshake!="client_hello"{t.Fatalf("%v %v",got,e)}
 if len(inspect(payload[:6]))!=0 {t.Fatal("truncated record accepted")}
}
