package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/princemathew/kerberos-experiments/internal/clientutil"
	"github.com/princemathew/kerberos-experiments/internal/paths"
)

func main() {
	mode := flag.String("mode", "server", "server or client")
	addr := flag.String("addr", "127.0.0.1:8080", "listen or connect address")
	spn := flag.String("spn", "HTTP/toygss.toy.lab", "service principal name (short form)")
	flag.Parse()

	switch *mode {
	case "server":
		runServer(*addr)
	case "client":
		runClient(*addr, *spn)
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", *mode)
		os.Exit(2)
	}
}

func runServer(addr string) {
	kt, err := keytab.Load(paths.Keytab())
	if err != nil {
		log.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from toygss (authenticated via SPNEGO)\n")
	})
	h := spnego.SPNEGOKRB5Authenticate(handler, kt, service.Logger(log.New(os.Stderr, "toygss ", log.LstdFlags)))
	fmt.Printf("SPNEGO/Kerberos HTTP server on http://%s\n", addr)
	log.Fatal(http.ListenAndServe(addr, h))
}

func runClient(addr, spn string) {
	cfg, err := clientutil.LoadKrb5Config()
	if err != nil {
		log.Fatal(err)
	}
	rec, err := clientutil.LoadKCMRecord()
	if err != nil {
		log.Fatal(err)
	}
	cl := client.NewWithPassword(rec.Principal, rec.Realm, rec.Password, cfg, client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		log.Fatal(err)
	}
	spnegoCl := spnego.NewClient(cl, nil, spn)
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	resp, err := spnegoCl.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Printf("HTTP %s\n", resp.Status)
	io.Copy(os.Stdout, resp.Body)

	demoRawGSS(cl, spn, keytabForDemo())
}

func keytabForDemo() *keytab.Keytab {
	kt, err := keytab.Load(paths.Keytab())
	if err != nil {
		return keytab.New()
	}
	return kt
}

func demoRawGSS(cl *client.Client, spn string, kt *keytab.Keytab) {
	clientMech := spnego.SPNEGOClient(cl, spn)
	if err := clientMech.AcquireCred(); err != nil {
		log.Printf("AcquireCred: %v", err)
		return
	}
	tok, err := clientMech.InitSecContext()
	if err != nil {
		log.Printf("InitSecContext: %v", err)
		return
	}
	serverMech := spnego.SPNEGOService(kt, service.SName(spn))
	ok, ctx, status := serverMech.AcceptSecContext(tok)
	fmt.Printf("GSS AcceptSecContext: ok=%v status=%v ctx=%v\n", ok, status, ctx != nil)
	_ = context.Background()
	_ = gssapi.StatusComplete
}
