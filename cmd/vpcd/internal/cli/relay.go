package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/vpcd"
	"github.com/smartcard-go/vpcd/pcscrelay"
	"github.com/smartcard-go/vpcd/policy"
	"github.com/spf13/cobra"
)

func (a *App) relayCmd() *cobra.Command {
	var (
		readerSel     string
		connectAddr   string
		listenAddr    string
		policyName    string
		slotArgs      []string
		minPINRetries int
		shareName     string
		trace         bool
		tFlags        tlsFlags
	)

	cmd := &cobra.Command{
		Use:   "relay",
		Short: "expose a local PC/SC smart card over VPCD with PIV policy filtering",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			readerSel = strings.TrimSpace(a.cfgString(cmd, "reader", readerSel))
			connectAddr = strings.TrimSpace(a.cfgString(cmd, "connect", connectAddr))
			listenAddr = strings.TrimSpace(a.cfgString(cmd, "listen", listenAddr))
			policyName = strings.TrimSpace(a.cfgString(cmd, "policy", policyName))
			slotArgs = a.cfgStringSlice(cmd, "slots", slotArgs)
			minPINRetries = a.cfgInt(cmd, "min-pin-retries", minPINRetries)
			shareName = strings.TrimSpace(a.cfgString(cmd, "share", shareName))
			trace = a.cfgBool(cmd, "trace", trace)

			if (connectAddr == "") == (listenAddr == "") {
				return clierr.Usage("specify exactly one of --connect or --listen")
			}

			mode, err := policy.ParseMode(policyName)
			if err != nil {
				return clierr.Usage("%v", err)
			}
			slots, err := parseSlots(slotArgs)
			if err != nil {
				return err
			}
			if minPINRetries < 0 {
				return clierr.Usage("--min-pin-retries must be >= 0")
			}
			share, err := parseShareMode(shareName)
			if err != nil {
				return err
			}

			var tlsCfg *tls.Config
			if connectAddr != "" {
				tlsCfg, err = a.buildClientTLS(cmd, tFlags, connectAddr)
			} else {
				tlsCfg, err = a.buildServerTLS(cmd, tFlags, listenAddr)
			}
			if err != nil {
				return err
			}

			readerName, err := selectLocalReader(cmd.Context(), readerSel)
			if err != nil {
				return err
			}

			logger := a.logger()
			relayCard := pcscrelay.New(
				pcsc.Reader(readerName),
				pcscrelay.WithShareMode(share),
				pcscrelay.WithCloseDisposition(pcsc.Unpower),
				pcscrelay.WithLogger(logger),
			)
			stopWatch := relayCard.StartWatch(cmd.Context())
			defer func() {
				stopWatch()
				_ = relayCard.Close()
			}()

			polCfg := policy.Config{
				Mode:                   mode,
				AllowedSlots:           slots,
				MinPINRetries:          minPINRetries,
				DisablePINLockoutGuard: minPINRetries == 0,
				Logger:                 logger,
			}
			if trace {
				polCfg.Trace = a.Err
			}
			guarded := policy.New(relayCard, polCfg)

			vpcdOpts := []vpcd.Option{
				vpcd.WithLogger(logger),
				vpcd.WithPowerOffOnDisconnect(true),
			}
			if tlsCfg != nil {
				vpcdOpts = append(vpcdOpts, vpcd.WithTLSConfig(tlsCfg))
			}

			logger.Info("starting vpcd card relay",
				slog.String("reader", readerName),
				slog.String("policy", mode.String()),
				slog.Int("min_pin_retries", minPINRetries),
				slog.String("share", share.String()),
			)

			if connectAddr != "" {
				err = vpcd.DialAndServe(cmd.Context(), connectAddr, guarded, vpcdOpts...)
			} else {
				err = vpcd.ListenAndServe(cmd.Context(), listenAddr, guarded, vpcdOpts...)
			}
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		},
	}

	fs := cmd.Flags()
	fs.StringVarP(&readerSel, "reader", "r", "", "PC/SC reader name, substring, or index (auto-selected if only one reader is present)")
	fs.StringVar(&connectAddr, "connect", "", "remote bridge host:port to dial out to (env VPCD_CONNECT)")
	fs.StringVar(&listenAddr, "listen", "", "local or VPN host:port to listen on for bridge/vpcd connections")
	fs.StringVar(&policyName, "policy", "piv", "APDU firewall policy: piv, piv-admin, or passthrough")
	fs.StringSliceVar(&slotArgs, "slots", nil, "restrict GENERAL AUTHENTICATE to specific PIV slots (e.g. 9a,9d)")
	fs.IntVar(&minPINRetries, "min-pin-retries", policy.DefaultMinPINRetries, "block VERIFY when remaining PIN retries reach this threshold (0 disables)")
	fs.StringVar(&shareName, "share", "exclusive", "PC/SC share mode: exclusive or shared")
	fs.BoolVar(&trace, "trace", false, "write secret-redacted APDU traces to stderr")
	registerTLSFlags(cmd, &tFlags)

	return cmd
}

func selectLocalReader(ctx context.Context, selector string) (string, error) {
	readers, err := pcsc.ReadersContext(ctx)
	if err != nil {
		if errors.Is(err, pcsc.ErrNoReadersAvailable) {
			return "", clierr.Explain("no smartcard readers attached", err)
		}
		return "", err
	}
	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	if selector == "" {
		if len(names) == 1 {
			return names[0], nil
		}
		return "", clierr.Usage("multiple readers attached; select one with --reader")
	}
	return cobrax.SelectReader(names, selector)
}

func parseSlots(args []string) ([]piv.Slot, error) {
	if len(args) == 0 {
		return nil, nil
	}
	slots := make([]piv.Slot, 0, len(args))
	for _, raw := range args {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var s piv.Slot
		if err := s.UnmarshalText([]byte(raw)); err != nil {
			return nil, clierr.Usage("invalid slot %q: %v", raw, err)
		}
		slots = append(slots, s)
	}
	return slots, nil
}

func parseShareMode(name string) (pcsc.ShareMode, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "exclusive":
		return pcsc.Exclusive, nil
	case "shared":
		return pcsc.Shared, nil
	default:
		return 0, clierr.Usage("invalid --share %q: want exclusive or shared", name)
	}
}
