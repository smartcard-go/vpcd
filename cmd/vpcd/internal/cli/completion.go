package cli

import (
	"fmt"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/spf13/cobra"
)

var examples = map[string]string{
	"":            "vpcd readers\nvpcd relay --connect vpn-server.example:35963 --tls-ca ca.pem --tls-cert relay.pem --tls-key relay.key\nvpcd bridge --listen 10.8.0.1:35963 --vpcd-listen 127.0.0.1:35963 --tls-ca ca.pem --tls-cert bridge.pem --tls-key bridge.key\nvpcd status",
	"readers":     "vpcd readers",
	"relay":       "vpcd relay --reader 0 --connect 10.8.0.1:35963 --policy piv --slots 9a,9d --tls-ca ca.pem --tls-cert relay.pem --tls-key relay.key\nvpcd relay --listen 10.8.0.5:35963 --tls-ca ca.pem --tls-cert relay.pem --tls-key relay.key --allow-subject cloud-bridge",
	"bridge":      "vpcd bridge --listen 10.8.0.1:35963 --vpcd-listen 127.0.0.1:35963 --tls-ca ca.pem --tls-cert bridge.pem --tls-key bridge.key --allow-subject work-laptop",
	"status":      "vpcd status\nvpcd status 127.0.0.1:35963 --piv=false\nvpcd status 10.8.0.5:35963 --tls-ca ca.pem --tls-cert client.pem --tls-key client.key",
	"config show": "vpcd config show",
}

func readerNames() ([]string, error) {
	readers, err := pcsc.Readers()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	return names, nil
}

func completeSlots(_ *cobra.Command, _ []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
	prefix := ""
	partial := toComplete
	if idx := strings.LastIndex(toComplete, ","); idx >= 0 {
		prefix = toComplete[:idx+1]
		partial = toComplete[idx+1:]
	}
	lower := strings.ToLower(partial)

	var out []cobra.Completion
	for s := range piv.Slots() {
		ref, _ := s.MarshalText()
		code := strings.ToLower(string(ref))
		if strings.HasPrefix(code, lower) {
			out = append(out, cobra.CompletionWithDesc(prefix+code, s.Name()))
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveKeepOrder
}

func registerCompletions(root *cobra.Command) {
	pemFiles := cobrax.CompleteFileExts("pem", "crt", "cer", "key")
	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config": cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"reader": cobrax.CompleteReaders(readerNames),
		"policy": cobrax.CompleteStatic(
			"piv\tPIV cardholder operations only (block admin commands)",
			"piv-admin\tPIV operations including key/cert provisioning and PIN/PUK changes",
			"passthrough\tforward all APDUs unmodified with audit logging",
		),
		"slots": completeSlots,
		"share": cobrax.CompleteStatic(
			"exclusive\texclusive PC/SC reader lock (default)",
			"shared\tshared PC/SC reader access",
		),
		"tls-ca":            pemFiles,
		"tls-cert":          pemFiles,
		"tls-key":           pemFiles,
		"min-pin-retries":   cobra.NoFileCompletions,
		"connect":           cobra.NoFileCompletions,
		"listen":            cobra.NoFileCompletions,
		"vpcd-listen":       cobra.NoFileCompletions,
		"vpcd-dial":         cobra.NoFileCompletions,
		"tls-server-name":   cobra.NoFileCompletions,
		"allow-subject":     cobra.NoFileCompletions,
		"allow-fingerprint": cobra.NoFileCompletions,
	})
	if st, _, err := root.Find([]string{"status"}); err == nil && st != nil {
		st.ValidArgsFunction = cobrax.CompleteArgs(func() ([]string, cobra.ShellCompDirective) {
			return []string{fmt.Sprintf("127.0.0.1:%d\tdefault local VPCD port", 35963)}, cobra.ShellCompDirectiveNoFileComp
		})
	}
	cobrax.ApplyNoFileCompletions(root)
}
