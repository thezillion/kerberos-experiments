package main

import (
	"fmt"
	"os"
	"time"

	"github.com/princemathew/kerberos-experiments/internal/ccache"
	"github.com/princemathew/kerberos-experiments/internal/clientutil"
)

func main() {
	raw, err := clientutil.LoadCCacheBytes()
	if err != nil {
		fmt.Fprintf(os.Stderr, "klist: %v\n", err)
		os.Exit(1)
	}
	princ, entries, err := ccache.List(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "klist: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Ticket cache: KCM (default)\n")
	fmt.Printf("Default principal: %s\n\n", princ)
	fmt.Printf("%-28s %-28s %s\n", "Service principal", "Valid until", "Flags")
	for _, e := range entries {
		exp := e.End.UTC().Format(time.RFC3339)
		if e.End.IsZero() {
			exp = "-"
		}
		fmt.Printf("%-28s %-28s %x\n", e.Server, exp, e.Flags)
	}
}
