package tlsx

import (
    "crypto/tls"
    "crypto/x509"
    "log"
    "net/http"
    "os"
)

func ServerConfig(certFile, keyFile string) (*tls.Config, error) {
    pair, err := tls.LoadX509KeyPair(certFile, keyFile)
    if err != nil {
        return nil, err
    }
    return &tls.Config{
        MinVersion:   tls.VersionTLS12,
        Certificates: []tls.Certificate{pair},
    }, nil
}

func ClientPool(caFile string) (*x509.CertPool, error) {
    pem, err := os.ReadFile(caFile)
    if err != nil {
        return nil, err
    }
    pool := x509.NewCertPool()
    pool.AppendCertsFromPEM(pem)
    return pool, nil
}

func Parse(der []byte) (*x509.Certificate, error) { return x509.ParseCertificate(der) }

func Serve(addr string, cfg *tls.Config, h http.Handler) error {
    log.Printf("tls: serving on %s", addr)
    srv := &http.Server{Addr: addr, Handler: h, TLSConfig: cfg}
    return srv.ListenAndServeTLS("", "")
}
