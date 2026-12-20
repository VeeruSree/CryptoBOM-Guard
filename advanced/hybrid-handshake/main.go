package main
import ("crypto/tls";"crypto/ecdsa";"crypto/elliptic";"crypto/rand";"crypto/x509";"math/big";"time";"net";"fmt";"os")
func main(){
 key,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);must(e)
 template:=&x509.Certificate{SerialNumber:big.NewInt(1),NotBefore:time.Now().Add(-time.Minute),NotAfter:time.Now().Add(time.Hour),DNSNames:[]string{"localhost"},KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
 der,e:=x509.CreateCertificate(rand.Reader,template,template,&key.PublicKey,key);must(e)
 cert,e:=x509.ParseCertificate(der);must(e);roots:=x509.NewCertPool();roots.AddCert(cert)
 group:=[]tls.CurveID{tls.X25519MLKEM768}
 l,e:=tls.Listen("tcp","127.0.0.1:0",&tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{der},PrivateKey:key}},MinVersion:tls.VersionTLS13,CurvePreferences:group});must(e);defer l.Close()
 done:=make(chan error,1)
 go func(){c,e:=l.Accept();if e==nil{defer c.Close();c.SetDeadline(time.Now().Add(5*time.Second));e=c.(*tls.Conn).Handshake()};done<-e}()
 c,e:=tls.DialWithDialer(&net.Dialer{Timeout:5*time.Second},"tcp",l.Addr().String(),&tls.Config{RootCAs:roots,ServerName:"localhost",MinVersion:tls.VersionTLS13,CurvePreferences:group});must(e);defer c.Close();must(<-done)
 if c.ConnectionState().Version!=tls.VersionTLS13{panic("wrong TLS version")}
 fmt.Println("{\"status\":\"passed\",\"group\":\"X25519MLKEM768\",\"evidence\":\"both peers restricted to sole hybrid group; verified certificate; completed TLS 1.3 handshake\"}")
}
func must(e error){if e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}
