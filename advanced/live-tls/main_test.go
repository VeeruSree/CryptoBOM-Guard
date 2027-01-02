package main
import("crypto/x509";"net/http";"net/http/httptest";"testing")
func TestVerifiedLocalTLS(t *testing.T){
 s:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){}));defer s.Close()
 roots:=x509.NewCertPool();roots.AddCert(s.Certificate())
 r,e:=assess(s.Listener.Addr().String(),"example.com",roots)
 if e!=nil{t.Fatal(e)}
 if r["verified"]!=true||r["cipher"]==""||len(r["peer_certificates"].([]Cert))==0{t.Fatal(r)}
 if _,e=assess(s.Listener.Addr().String(),"wrong.invalid",roots);e==nil{t.Fatal("accepted wrong hostname")}
}
