package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/princemathew/kerberos-experiments/internal/kcm"
	"github.com/princemathew/kerberos-experiments/internal/paths"
)

func main() {
	socket := flag.String("socket", paths.KCMSocket(), "Unix socket path")
	flag.Parse()
	if err := kcm.NewServer(*socket).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "kcm: %v\n", err)
		os.Exit(1)
	}
}
