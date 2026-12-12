- `aegis tls-config <path>... [--write] [--json]` puts the hybrid group `X25519MLKEM768` first in explicit TLS
  key-exchange group lists: nginx (`ssl_ecdh_curve`, `ssl_conf_command Groups`), Apache httpd
  (`SSLOpenSSLConfCmd Curves|Groups`), HAProxy (`ssl-default-*-curves` and `curves` on `bind` lines), Envoy
  (`ecdh_curves`) and ingress-nginx (`ssl-ecdh-curve`). The default is a dry run that prints a diff and exits 1
  while an edit is pending. `auto` and lists that already name an ML-KEM group are left alone. Lists of NIST curves
  only, and configurations that disable TLS 1.3, get an advisory instead of an edit. The new group needs OpenSSL
  3.5+ or BoringSSL/AWS-LC with ML-KEM.
- The scanner no longer reports `ECDH_X25519` on a group list that already offers an ML-KEM hybrid, so a re-scan
  after `tls-config` comes back clean. It also detects HAProxy `ssl-default-bind-curves` / `ssl-default-server-curves`.
