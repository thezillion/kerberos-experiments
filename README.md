# Toy Kerberos (Go)

A small, self-contained Kerberos playground for learning and experimentation. It implements a **toy KDC** (AS/TGS), **KCM-style credential cache**, **password and simplified PKINIT** initial authentication, configurable **KDC policies**, and a **GSSAPI/SPNEGO** HTTP example — all in Go using [gokrb5](https://github.com/jcmturner/gokrb5) for Kerberos message crypto and SPNEGO.

This is **not** a production KDC. It does not implement full RFC 4556 PKINIT (no CMS/DH), FAST, referrals, or every enctype.

## Components

| Piece | Binary | Role |
|-------|--------|------|
| KDC | `toykdc` | AS-REQ/AS-REP, TGS-REQ/TGS-REP over TCP (MIT-framed) on port 8888 |
| KCM | `toykcm` | Credential cache daemon (Unix socket), stores MIT ccache v4 blobs |
| Client | `kinit`, `klist`, `kdestroy` | Obtain/list/destroy tickets via KCM |
| GSS demo | `toygss` | SPNEGO HTTP client/server using gokrb5 GSSAPI wrappers |

Default realm: **TOY.LAB**

## Quick start

```bash
make setup
source ~/.toykerb/env.sh

# terminal 1
toykcm

# terminal 2
toykdc -config "$TOYKERB_HOME/config/kdc.yaml"

# terminal 3
kinit -p alice -password alice-secret
klist

# PKINIT (toy profile — cert signed by toy CA)
kinit -p pkuser -pkinit -cert "$TOYKERB_HOME/data/pkuser.pem" -password pkuser-secret

# GSSAPI / SPNEGO
toygss -mode server &
toygss -mode client -addr 127.0.0.1:8080 -spn HTTP/toygss.toy.lab
```

## Configuration

- **Client**: `~/.toykerb/config/krb5.conf` — KDC address, enctypes, `default_ccache_name = KCM:toy:%{uid}:primary`
- **KDC policies**: `~/.toykerb/config/kdc.yaml` — ticket lifetimes, `require_preauth`, `allow_pkinit`, enctypes, listen address
- **Principals**: `~/.toykerb/config/principals.yaml` — passwords and PKINIT cert subject mappings

## PKINIT (toy)

Full PKINIT is not implemented. The KDC accepts `PA-PK-AS-REQ` (type 16) containing an ASN.1 **Toy PKINIT** structure: client cert DER, bound AS-REQ bytes, and RSA-SHA256 signature verified against `data/ca.pem`. The cert subject must map to a principal in `principals.yaml`.

The AS-REP encrypted part is still encrypted with the principal's **password-based long-term key** (same as MIT-style KDC behavior for the encrypted KDC reply).

## Protocol notes

- KDC listens on **TCP** with 4-byte big-endian length framing (RFC 4120 §7.2.2), matching gokrb5 client defaults with `udp_preference_limit = 1`.
- KCM uses a simple Unix-socket binary protocol (see `internal/kcm/protocol.go`).

## Project layout

```
cmd/          toykdc, toykcm, kinit, klist, kdestroy, toygss
internal/
  kdc/        AS/TGS handlers
  kcm/        credential manager
  pkinit/     toy PKINIT
  ccache/     MIT ccache v4 writer
  realm/      policies + principal DB
config/       templates copied by setup.sh
scripts/      setup.sh, keytabgen.go
```

## License

MIT (see go.mod dependencies for third-party licenses).
