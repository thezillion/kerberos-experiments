#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOYKERB="${TOYKERB_HOME:-$HOME/.toykerb}"

mkdir -p "$TOYKERB"/{config,data,run}
cp -f "$ROOT/config/krb5.conf" "$TOYKERB/config/"
cp -f "$ROOT/config/kdc.yaml" "$TOYKERB/config/"
cp -f "$ROOT/config/principals.yaml" "$TOYKERB/config/"

# Fix paths inside deployed kdc.yaml
sed -i.bak "s|data/toy.lab.keytab|$TOYKERB/data/toy.lab.keytab|g" "$TOYKERB/config/kdc.yaml"
sed -i.bak "s|config/principals.yaml|$TOYKERB/config/principals.yaml|g" "$TOYKERB/config/kdc.yaml"
sed -i.bak "s|data/ca.pem|$TOYKERB/data/ca.pem|g" "$TOYKERB/config/kdc.yaml"
rm -f "$TOYKERB/config/kdc.yaml.bak"

export KRB5_CONFIG="$TOYKERB/config/krb5.conf"
export KRB5CCNAME="KCM:toy:$(id -u):primary"

echo "==> Building tools"
(cd "$ROOT" && go build -o "$TOYKERB/bin/toykdc" ./cmd/toykdc)
(cd "$ROOT" && go build -o "$TOYKERB/bin/toykcm" ./cmd/toykcm)
(cd "$ROOT" && go build -o "$TOYKERB/bin/kinit" ./cmd/kinit)
(cd "$ROOT" && go build -o "$TOYKERB/bin/klist" ./cmd/klist)
(cd "$ROOT" && go build -o "$TOYKERB/bin/kdestroy" ./cmd/kdestroy)
(cd "$ROOT" && go build -o "$TOYKERB/bin/toygss" ./cmd/toygss)

echo "==> Generating PKINIT CA and user cert"
openssl req -x509 -newkey rsa:2048 -keyout "$TOYKERB/data/ca.key" -out "$TOYKERB/data/ca.pem" -days 3650 -nodes \
  -subj "/CN=Toy Kerberos CA" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$TOYKERB/data/pkuser.key" -out "$TOYKERB/data/pkuser.csr" -nodes \
  -subj "/CN=pkuser@TOY.LAB" 2>/dev/null
openssl x509 -req -in "$TOYKERB/data/pkuser.csr" -CA "$TOYKERB/data/ca.pem" -CAkey "$TOYKERB/data/ca.key" \
  -out "$TOYKERB/data/pkuser.crt" -days 825 -sha256 2>/dev/null
cat "$TOYKERB/data/pkuser.crt" "$TOYKERB/data/pkuser.key" > "$TOYKERB/data/pkuser.pem"

echo "==> Generating realm keytab"
(cd "$ROOT" && go run ./scripts/keytabgen.go "$TOYKERB/data/toy.lab.keytab")

cat >"$TOYKERB/env.sh" <<EOF
export TOYKERB_HOME="$TOYKERB"
export KRB5_CONFIG="$TOYKERB/config/krb5.conf"
export KRB5CCNAME="KCM:toy:\$(id -u):primary"
export PATH="$TOYKERB/bin:\$PATH"
EOF

echo ""
echo "Setup complete. Source environment:"
echo "  source $TOYKERB/env.sh"
echo ""
echo "Start (two terminals):"
echo "  toykcm"
echo "  toykdc -config $TOYKERB/config/kdc.yaml"
echo ""
echo "Obtain tickets:"
echo "  kinit -p alice -password alice-secret"
echo "  kinit -p pkuser -pkinit -cert $TOYKERB/data/pkuser.pem -password pkuser-secret"
echo "  klist"
echo ""
echo "GSSAPI demo:"
echo "  toygss -mode server &"
echo "  toygss -mode client -addr 127.0.0.1:8080"
