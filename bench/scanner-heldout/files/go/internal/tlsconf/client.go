package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"
)

// UpstreamClient talks to backend pools. The "tls" in tlsHandshakeBudget below
// is only a timeout knob.
func UpstreamClient(roots *x509.CertPool, serverName string) *http.Client {
	tlsHandshakeBudget := 5 * time.Second
	tr := &http.Transport{
		TLSHandshakeTimeout: tlsHandshakeBudget,
		TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			ServerName: serverName,
			MinVersion: tls.VersionTLS13,
		},
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

// PeerSummary describes the negotiated session for access logs.
func PeerSummary(cs tls.ConnectionState) string {
	if len(cs.PeerCertificates) == 0 {
		return "anonymous"
	}
	return cs.PeerCertificates[0].Subject.CommonName + " " + tls.VersionName(cs.Version)
}
