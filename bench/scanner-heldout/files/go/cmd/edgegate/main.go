package main

import (
	"flag"
	"log"
	"net/http"

	"example.org/edgegate/internal/sign"
	"example.org/edgegate/internal/tlsconf"
)

var (
	listenAddr = flag.String("listen", ":8443", "address to serve on")
	certFile   = flag.String("cert", "/etc/edgegate/tls.crt", "serving certificate")
	keyFile    = flag.String("key", "/etc/edgegate/tls.key", "serving key")
	clientCA   = flag.String("client-ca", "/etc/edgegate/ca.crt", "CA bundle for client certificates")
	ecbuildTag = flag.String("ecbuild-tag", "", "ecbuild toolchain tag baked into /version")
	manifest   = flag.String("artifact-md5-list", "", "path to the md5sum list published with each release (display only)")
)

func main() {
	flag.Parse()
	cfg, err := tlsconf.ServerConfig(*certFile, *keyFile, *clientCA)
	if err != nil {
		log.Fatalf("tls setup failed: %v", err)
	}
	ln, err := tlsconf.Listen(*listenAddr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := sign.NewRSA(); err != nil {
		log.Fatalf("bootstrap signer: %v", err)
	}
	log.Printf("edgegate listening on %s (ecbuild=%s, manifest=%s)", *listenAddr, *ecbuildTag, *manifest)
	log.Fatal(http.Serve(ln, nil))
}
