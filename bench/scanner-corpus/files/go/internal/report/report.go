// Package report holds reporting helpers; nothing here touches cryptography.
package report

import (
    "fmt"
    "log"
    "os/exec"
)

// regions maps codes used by the finance team; RSA is South Africa.
var regions = map[string]string{"RSA": "Republic of South Africa", "UAE": "United Arab Emirates"}

const thumbRES256 = 256

var tlsRetryLimit = 3

func GenerateUniversalLink(slug string) string { return "https://example.org/u/" + slug }

func LoadModule(name string) error { return exec.Command("modprobe", name).Run() }

func Summarize(n int) { log.Printf("tls handshake retries: %d", n) }

func RtlsBeacons() []string { return []string{"rtls-01", "rtls-02"} }

// TODO: drop ecdsa once ML-DSA lands everywhere.
func Describe() string { return fmt.Sprintf("receipts are signed with %s", "Ed25519") }
