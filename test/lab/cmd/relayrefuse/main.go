// Command relayrefuse opens correct connections to a lab relay and sends random
// bytes as the token, so that the relay refuses each of them (P4-08, AB-08).
package main

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "relayrefuse:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "", "address of the relay")
	name := flag.String("server-name", "", "TLS name of the relay")
	caFile := flag.String("ca", "", "file with the lab CA")
	count := flag.Int("count", 40, "number of refused tokens")
	flag.Parse()
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("no CA certificate")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: *name, RootCAs: roots, NextProtos: []string{relayproto.RelayALPN}}
	for range *count {
		if err := refuse(*addr, cfg); err != nil {
			return err
		}
		// The relay admits 10 handshakes a second from one address.
		time.Sleep(150 * time.Millisecond)
	}
	fmt.Printf("refused=%d\n", *count)
	return nil
}

func refuse(addr string, cfg *tls.Config) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	hello, err := relayproto.EncodeClientHello(relayproto.ClientHelloFrame{
		MinMajor: relayproto.RelaySupportedMajor, MaxMajor: relayproto.RelaySupportedMajor,
		MinMinor: relayproto.RelaySupportedMinor, MaxMinor: relayproto.RelaySupportedMinor,
	})
	if err != nil {
		return err
	}
	if err := relayproto.WriteFrameAs(conn, relayproto.DirectionAgentToRelay, hello); err != nil {
		return err
	}
	if _, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitHello, relayproto.DirectionRelayToAgent); err != nil {
		return err
	}
	auth := relayproto.ClientAuthFrame{TokenWire: make([]byte, relaytoken.MinWireBytes)}
	_, _ = rand.Read(auth.TokenWire)
	_, _ = rand.Read(auth.ProofSig[:])
	frame, err := relayproto.EncodeClientAuth(auth)
	if err != nil {
		return err
	}
	if err := relayproto.WriteFrameAs(conn, relayproto.DirectionAgentToRelay, frame); err != nil {
		return err
	}
	answer, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitAuth, relayproto.DirectionRelayToAgent)
	if err != nil {
		return err
	}
	closed, err := relayproto.DecodeClose(answer.Payload)
	if err != nil || answer.Type != relayproto.FrameTypeClose || closed.Reason != relayproto.CloseReasonAuthFailed {
		return errors.New("the relay did not refuse the token")
	}
	return nil
}
