//go:build ignore

package main

import (
	"fmt"
	"os"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: keytabgen <path.keytab>")
		os.Exit(2)
	}
	kt := keytab.New()
	entries := []struct{ princ, realm, pass string }{
		{"krbtgt/TOY.LAB", "TOY.LAB", "krbtgt-pass"},
		{"alice", "TOY.LAB", "alice-secret"},
		{"bob", "TOY.LAB", "bob-secret"},
		{"pkuser", "TOY.LAB", "pkuser-secret"},
		{"HTTP/toygss.toy.lab", "TOY.LAB", "http-service-secret"},
	}
	for _, e := range entries {
		if err := kt.AddEntry(e.princ, e.realm, e.pass, time.Now().UTC(), 1, etypeID.AES256_CTS_HMAC_SHA1_96); err != nil {
			panic(err)
		}
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if _, err := kt.Write(f); err != nil {
		panic(err)
	}
}
