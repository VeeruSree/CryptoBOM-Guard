package main
import("crypto/tls";"crypto/x509";"crypto/rsa";"crypto/ecdsa";"crypto/ed25519";"encoding/json";"flag";"fmt";"net";"os";"time")
type Cert struct { Subject string; Issuer string; Expires time.Time; Algorithm string; Bits int }
func certificate(c *x509.Certificate) Cert {
 b:=0
 switch k:=c.PublicKey.(type){case *rsa.PublicKey:b=k.N.BitLen();case *ecdsa.PublicKey:b=k.Curve.Params().BitSize;case ed25519.PublicKey:b=256}
 return Cert{c.Subject.String(),c.Issuer.String(),c.NotAfter,c.PublicKeyAlgorithm.String(),b}
}
func assess(address,host string,roots *x509.CertPool)(map[string]any,error){
 c,e:=tls.DialWithDialer(&net.Dialer{Timeout:8*time.Second},"tcp",address,&tls.Config{ServerName:host,RootCAs:roots,MinVersion:tls.VersionTLS12})
 if e!=nil{return nil,e};defer c.Close()
 s:=c.ConnectionState();chain:=[]Cert{};for _,p:=range s.PeerCertificates{chain=append(chain,certificate(p))}
 return map[string]any{"host":host,"version":tls.VersionName(s.Version),"cipher":tls.CipherSuiteName(s.CipherSuite),"verified":len(s.VerifiedChains)>0,"peer_certificates":chain,"mode":"active authorized endpoint"},nil
}
func main(){host:=flag.String("host","","Authorized endpoint hostname");port:=flag.String("port","443","Port");flag.Parse();if *host==""{flag.Usage();os.Exit(2)};r,e:=assess(net.JoinHostPort(*host,*port),*host,nil);if e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)};json.NewEncoder(os.Stdout).Encode(r)}
