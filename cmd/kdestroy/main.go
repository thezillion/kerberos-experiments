package main

import (
	"fmt"
	"os"

	"github.com/princemathew/kerberos-experiments/internal/clientutil"
)

func main() {
	if err := clientutil.DestroyCCache(); err != nil {
		fmt.Fprintf(os.Stderr, "kdestroy: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Credentials destroyed")
}
