package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/vpcd"
	"github.com/spf13/cobra"
)

func (a *App) bridgeCmd() *cobra.Command {
	var (
		listenAddr     string
		connectAddr    string
		vpcdListenAddr string
		vpcdDialAddr   string
		tFlags         tlsFlags
	)

	cmd := &cobra.Command{
		Use:   "bridge",
		Short: "terminate TLS 1.3 mTLS and bridge remote VPCD relays to local ifd-vpcd on loopback",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			listenAddr = strings.TrimSpace(a.cfgString(cmd, "listen", listenAddr))
			connectAddr = strings.TrimSpace(a.cfgString(cmd, "connect", connectAddr))
			vpcdListenAddr = strings.TrimSpace(a.cfgString(cmd, "vpcd-listen", vpcdListenAddr))
			vpcdDialAddr = strings.TrimSpace(a.cfgString(cmd, "vpcd-dial", vpcdDialAddr))

			if (listenAddr == "") == (connectAddr == "") {
				return clierr.Usage("specify exactly one of --listen or --connect")
			}
			if vpcdListenAddr != "" && vpcdDialAddr != "" {
				return clierr.Usage("specify only one of --vpcd-listen or --vpcd-dial")
			}
			if vpcdListenAddr == "" && vpcdDialAddr == "" {
				vpcdListenAddr = fmt.Sprintf("127.0.0.1:%d", vpcd.DefaultPort)
			}

			if vpcdListenAddr != "" && !vpcd.IsLoopbackAddr(vpcdListenAddr) {
				return clierr.Usage("--vpcd-listen %q must be a loopback address (plaintext ifd-vpcd traffic cannot bind off-host)", vpcdListenAddr)
			}
			if vpcdDialAddr != "" && !vpcd.IsLoopbackAddr(vpcdDialAddr) {
				return clierr.Usage("--vpcd-dial %q must be a loopback address (plaintext ifd-vpcd traffic cannot target off-host)", vpcdDialAddr)
			}

			var (
				tlsCfg *tls.Config
				err    error
			)
			if listenAddr != "" {
				tlsCfg, err = a.buildServerTLS(cmd, tFlags, listenAddr)
			} else {
				tlsCfg, err = a.buildClientTLS(cmd, tFlags, connectAddr)
			}
			if err != nil {
				return err
			}

			logger := a.logger()
			logger.Info("starting vpcd bridge",
				slog.String("remote_listen", listenAddr),
				slog.String("remote_connect", connectAddr),
				slog.String("vpcd_listen", vpcdListenAddr),
				slog.String("vpcd_dial", vpcdDialAddr),
			)

			err = vpcd.RunBridge(cmd.Context(), vpcd.BridgeConfig{
				RemoteListen: listenAddr,
				RemoteDial:   connectAddr,
				LocalListen:  vpcdListenAddr,
				LocalDial:    vpcdDialAddr,
				TLSConfig:    tlsCfg,
				Logger:       logger,
			})
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		},
	}

	fs := cmd.Flags()
	fs.StringVar(&listenAddr, "listen", "", "host:port to listen on for incoming remote relay connections")
	fs.StringVar(&connectAddr, "connect", "", "remote relay host:port to dial out to")
	fs.StringVar(&vpcdListenAddr, "vpcd-listen", "", "local loopback host:port for ifd-vpcd reversed mode (default 127.0.0.1:35963)")
	fs.StringVar(&vpcdDialAddr, "vpcd-dial", "", "local loopback host:port where ifd-vpcd listens (e.g. 127.0.0.1:35963)")
	registerTLSFlags(cmd, &tFlags)

	return cmd
}
