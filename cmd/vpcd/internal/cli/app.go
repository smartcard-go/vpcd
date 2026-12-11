// Package cli implements the vpcd command-line interface on Cobra and clikit.
package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime/debug"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/vpcd"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// App holds I/O streams, parsed configuration, and flags for one CLI run.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	v          *viper.Viper
	configFile string
	configUsed string
	verbose    bool
}

// Execute runs the vpcd CLI and returns a stable exit code.
func Execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	app := &App{In: stdin, Out: stdout, Err: stderr}
	root := app.NewRootCmd()

	err := cobrax.Execute(ctx, root, args, app.Err)
	if err == nil {
		return clierr.ExitOK
	}
	if errors.Is(err, cobrax.ErrHelpShown) {
		return clierr.ExitUsage
	}
	code := clierr.ExitCode(err, vpcdClassifier)
	if code != clierr.ExitInterrupted {
		if msg := clierr.Reason(err); msg != "" {
			_, _ = fmt.Fprintln(app.Err, "vpcd:", msg)
		}
	}
	return code
}

func vpcdClassifier(err error) (int, bool) {
	switch {
	case errors.Is(err, vpcd.ErrCardRemoved),
		errors.Is(err, pcsc.ErrNoReadersAvailable),
		errors.Is(err, pcsc.ErrNoSmartcard),
		errors.Is(err, pcsc.ErrRemovedCard),
		errors.Is(err, pcsc.ErrReaderUnavailable),
		errors.Is(err, pcsc.ErrUnknownReader),
		errors.Is(err, piv.ErrNotFound):
		return clierr.ExitNoCard, true
	case errors.Is(err, piv.ErrBlocked):
		return clierr.ExitAuth, true
	}
	return 0, false
}

// NewRootCmd constructs a fresh Cobra command tree bound to a.
func (a *App) NewRootCmd() *cobra.Command {
	a.Out = cmp.Or(a.Out, io.Discard)
	a.Err = cmp.Or(a.Err, io.Discard)
	a.v = nil
	a.configFile = ""
	a.configUsed = ""
	a.verbose = false

	root := &cobra.Command{
		Use:           "vpcd",
		Short:         "remote PC/SC smart card relay and mTLS bridge using vsmartcard (ifd-vpcd)",
		Version:       version(),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			switch cmd.Name() {
			case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
				return nil
			}
			if p := cmd.Parent(); p != nil && p.Name() == "completion" {
				return nil
			}
			return a.loadConfig(cmd)
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("vpcd version {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&a.configFile, "config", "", "path to YAML, TOML, or JSON config file (default: ~/.config/vpcd/config.*; env VPCD_CONFIG)")
	pf.BoolVarP(&a.verbose, "verbose", "v", false, "enable verbose debug logs and extra status details (env VPCD_VERBOSE)")

	root.AddCommand(
		a.readersCmd(),
		a.relayCmd(),
		a.bridgeCmd(),
		a.statusCmd(),
		a.configCmd(),
	)

	cobrax.AttachExamples(root, examples)
	registerCompletions(root)
	return root
}

func (a *App) logger() *slog.Logger {
	level := slog.LevelInfo
	if a.verbose {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(a.Err, &slog.HandlerOptions{Level: level}))
}

func sanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}
