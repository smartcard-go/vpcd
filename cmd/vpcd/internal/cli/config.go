package cli

import (
	"os"
	"strconv"
	"strings"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.configFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("VPCD_CONFIG")
	}
	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "vpcd",
		EnvPrefix:     "VPCD",
		ConfigFile:    cfgFile,
		Defaults:      map[string]any{"policy": "piv", "min-pin-retries": 1, "share": "exclusive", "piv": true},
		ForbiddenKeys: clikitcfg.DefaultForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	a.v = v
	a.configUsed = usedFile
	if !cmd.Flags().Changed("verbose") {
		a.verbose = v.GetBool("verbose")
	}
	return nil
}

func (a *App) cfgString(cmd *cobra.Command, key, current string) string {
	if cmd.Flags().Changed(key) || a.v == nil {
		return current
	}
	if a.v.IsSet(key) {
		return a.v.GetString(key)
	}
	alt := strings.ReplaceAll(key, "-", "_")
	if a.v.IsSet(alt) {
		return a.v.GetString(alt)
	}
	return current
}

func (a *App) cfgBool(cmd *cobra.Command, key string, current bool) bool {
	if cmd.Flags().Changed(key) || a.v == nil {
		return current
	}
	if a.v.IsSet(key) {
		return a.v.GetBool(key)
	}
	alt := strings.ReplaceAll(key, "-", "_")
	if a.v.IsSet(alt) {
		return a.v.GetBool(alt)
	}
	return current
}

func (a *App) cfgInt(cmd *cobra.Command, key string, current int) int {
	if cmd.Flags().Changed(key) || a.v == nil {
		return current
	}
	if a.v.IsSet(key) {
		return a.v.GetInt(key)
	}
	alt := strings.ReplaceAll(key, "-", "_")
	if a.v.IsSet(alt) {
		return a.v.GetInt(alt)
	}
	return current
}

func (a *App) cfgStringSlice(cmd *cobra.Command, key string, current []string) []string {
	if cmd.Flags().Changed(key) || a.v == nil {
		return current
	}
	if a.v.IsSet(key) {
		return a.v.GetStringSlice(key)
	}
	alt := strings.ReplaceAll(key, "-", "_")
	if a.v.IsSet(alt) {
		return a.v.GetStringSlice(alt)
	}
	return current
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			s := sheet.New(a.Out)
			cfgFile := a.configUsed
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			s.Row("Config file", cfgFile)
			s.Row("Verbose", strconv.FormatBool(a.verbose))
			if a.v != nil {
				for _, k := range []string{
					"reader", "connect", "listen", "vpcd-listen", "vpcd-dial",
					"policy", "min-pin-retries", "share",
					"tls-ca", "tls-cert", "tls-key", "tls-server-name",
				} {
					if a.v.IsSet(k) {
						s.Row(k, a.v.GetString(k))
					}
				}
			}
			return s.Flush()
		},
	})
	return cmd
}
