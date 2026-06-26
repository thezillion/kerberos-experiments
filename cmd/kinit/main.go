package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/princemathew/kerberos-experiments/internal/clientutil"
)

func main() {
	principal := flag.String("p", "", "principal name (e.g. alice)")
	realm := flag.String("r", "", "realm (default from krb5.conf)")
	password := flag.String("password", "", "password (or KINIT_PASSWORD env)")
	pkinit := flag.Bool("pkinit", false, "use PKINIT with cert/key")
	cert := flag.String("cert", "", "client certificate PEM")
	key := flag.String("key", "", "client private key PEM (optional if key is in cert file)")
	flag.Parse()

	if *principal == "" {
		fmt.Fprintln(os.Stderr, "usage: kinit -p alice [-r TOY.LAB] [-password secret] | -pkinit -cert user.pem [-key user-key.pem]")
		os.Exit(2)
	}
	pass := *password
	if pass == "" {
		pass = os.Getenv("KINIT_PASSWORD")
	}
	var err error
	if *pkinit {
		if *cert == "" {
			fmt.Fprintln(os.Stderr, "-cert required for PKINIT")
			os.Exit(2)
		}
		if pass == "" {
			pass = os.Getenv("PKINIT_PASSWORD")
		}
		err = clientutil.LoginPKINIT(*principal, *realm, pass, *cert, *key)
	} else {
		if pass == "" {
			fmt.Fprintln(os.Stderr, "password required ( -password or KINIT_PASSWORD )")
			os.Exit(2)
		}
		err = clientutil.LoginPassword(*principal, *realm, pass)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "kinit: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Authenticated as %s (credentials stored in KCM)\n", *principal)
}
