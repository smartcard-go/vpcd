// Package vpcd implements Frank Morgner's virtual smart card (vsmartcard / ifd-vpcd)
// wire protocol in pure Go, along with an mTLS bridge for securely forwarding
// smart card traffic across networks to a remote PC/SC daemon.
//
// In the remote-PIV deployment model:
//   - The server running pcscd loads ifd-vpcd configured to connect to a local
//     loopback listener (for example 127.0.0.1:35963) managed by [RunBridge].
//   - The card-holder host runs [DialAndServe] (or the vpcd relay command) with a
//     [github.com/smartcard-go/vpcd/pcscrelay.Card] wrapped in a
//     [github.com/smartcard-go/vpcd/policy.Card] over TLS 1.3 with mutual
//     authentication ([ClientTLSConfig] and [ServerTLSConfig]).
//
// Root package vpcd uses the Go standard library only and introduces zero
// external dependencies.
package vpcd
