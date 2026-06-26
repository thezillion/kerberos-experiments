package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/princemathew/kerberos-experiments/internal/kdc"
	"github.com/princemathew/kerberos-experiments/internal/paths"
	"github.com/princemathew/kerberos-experiments/internal/realm"
)

func main() {
	policies := flag.String("config", paths.KDCConfig(), "KDC policy YAML")
	flag.Parse()

	pol, err := realm.LoadPolicies(*policies)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load policies: %v\n", err)
		os.Exit(1)
	}
	if pol.KeytabPath == "" {
		pol.KeytabPath = paths.Keytab()
	}
	if pol.PrincipalsPath == "" {
		pol.PrincipalsPath = paths.ConfigDir() + "/principals.yaml"
	}
	if pol.PKINITCACert == "" {
		pol.PKINITCACert = paths.CACert()
	}

	store, err := realm.Open(*policies, pol.PrincipalsPath, pol.KeytabPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open realm: %v\n", err)
		os.Exit(1)
	}

	if err := kdc.ListenAndServe(store); err != nil {
		fmt.Fprintf(os.Stderr, "kdc: %v\n", err)
		os.Exit(1)
	}
}
