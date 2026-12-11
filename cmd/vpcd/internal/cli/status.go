package cli

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/vpcd"
	"github.com/spf13/cobra"
)

const statusTimeout = 10 * time.Second

func (a *App) statusCmd() *cobra.Command {
	var (
		selectPIV bool
		tFlags    tlsFlags
	)

	cmd := &cobra.Command{
		Use:   "status [addr]",
		Short: "probe a VPCD endpoint for ATR and optional PIV application metadata",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			selectPIV = a.cfgBool(cmd, "piv", selectPIV)
			addr := fmt.Sprintf("127.0.0.1:%d", vpcd.DefaultPort)
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				addr = strings.TrimSpace(args[0])
			}

			tlsCfg, err := a.buildClientTLS(cmd, tFlags, addr)
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), statusTimeout)
			defer cancel()

			conn, err := dialStatus(ctx, addr, tlsCfg)
			if err != nil {
				return err
			}
			client := vpcd.NewClient(conn, vpcd.WithIOTimeout(statusTimeout))
			defer func() { _ = client.Close() }()

			if err := client.PowerOn(ctx); err != nil {
				return err
			}
			defer func() {
				offCtx, offCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				defer offCancel()
				_ = client.PowerOff(offCtx)
			}()

			atr, err := client.ATR(ctx)
			if err != nil {
				return err
			}

			s := sheet.New(a.Out)
			s.Row("Endpoint", addr)
			if subj, fp, isTLS := vpcd.PeerSummary(conn); isTLS {
				if subj != "" {
					s.Row("TLS peer", sanitizeLine(subj))
				}
				if fp != "" {
					s.Row("TLS fingerprint", fp)
				}
			}
			s.Row("ATR", strings.ToUpper(hex.EncodeToString(atr)))

			if selectPIV {
				card, selErr := piv.Select(ctx, client)
				switch {
				case selErr == nil:
					app := card.Application()
					s.Row("PIV", "present")
					s.Row("PIV version", app.Version.String())
					s.Row("PIV AID", strings.ToUpper(hex.EncodeToString(app.AID)))
					if app.Label != "" {
						s.Row("PIV label", sanitizeLine(app.Label))
					}
					if a.verbose && app.URL != "" {
						s.Row("PIV URL", sanitizeLine(app.URL))
					}
					if len(app.Algorithms) > 0 {
						algs := make([]string, len(app.Algorithms))
						for i, alg := range app.Algorithms {
							algs[i] = alg.String()
						}
						s.Row("Algorithms", strings.Join(algs, ", "))
					}
				case errors.Is(selErr, iso7816.ErrFileNotFound) || errors.Is(selErr, piv.ErrNotFound):
					s.Row("PIV", "not present")
				default:
					return selErr
				}
			}

			return s.Flush()
		},
	}

	cmd.Flags().BoolVar(&selectPIV, "piv", true, "select the PIV application and display application metadata")
	registerTLSFlags(cmd, &tFlags)
	return cmd
}

func dialStatus(ctx context.Context, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	d := &net.Dialer{Timeout: statusTimeout}
	if tlsCfg != nil {
		return (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	}
	return d.DialContext(ctx, "tcp", addr)
}
