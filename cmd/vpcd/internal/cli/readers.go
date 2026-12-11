package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

const readerProbeTimeout = 2 * time.Second

func (a *App) readersCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "readers",
		Aliases: []string{"ls"},
		Short:   "list local PC/SC smartcard readers and their card state",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			readers, err := pcsc.ReadersContext(cmd.Context())
			if errors.Is(err, pcsc.ErrNoReadersAvailable) {
				_, werr := fmt.Fprintln(a.Out, "no readers attached")
				return werr
			}
			if err != nil {
				return err
			}

			s := sheet.New(a.Out)
			s.Header("#", "reader", "state", "atr")
			for i, r := range readers {
				state, atr := probeReaderStatus(cmd.Context(), r)
				s.Row(strconv.Itoa(i), sanitizeLine(string(r)), state, atr)
			}
			return s.Flush()
		},
	}
}

func probeReaderStatus(ctx context.Context, r pcsc.Reader) (state, atr string) {
	probeCtx, cancel := context.WithTimeout(ctx, readerProbeTimeout)
	defer cancel()

	conn, err := r.Connect(probeCtx,
		pcsc.WithShareMode(pcsc.Shared),
		pcsc.WithCloseDisposition(pcsc.Leave),
	)
	if err != nil {
		switch {
		case errors.Is(err, pcsc.ErrNoSmartcard):
			return "empty", ""
		case errors.Is(err, pcsc.ErrUnresponsiveCard):
			return "unresponsive", ""
		case errors.Is(err, pcsc.ErrSharingViolation):
			return "busy", ""
		default:
			return sanitizeLine(err.Error()), ""
		}
	}
	defer func() { _ = conn.Close() }()

	st, err := conn.Do(probeCtx, func(tx *pcsc.Tx) (pcsc.Status, error) {
		return tx.Status()
	})
	if err != nil {
		return "present", ""
	}
	return "present", st.ATR.String()
}
