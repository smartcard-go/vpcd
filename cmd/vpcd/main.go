// Command vpcd relays smart cards over Frank Morgner's vsmartcard (ifd-vpcd)
// protocol with TLS 1.3 mutual authentication and SP 800-73-5 PIV APDU filtering.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/smartcard-go/vpcd/cmd/vpcd/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
