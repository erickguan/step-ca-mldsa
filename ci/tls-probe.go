// Test client only. CI compiles this into RUNNER_TEMP, outside the checkout.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	address := flag.String("address", "", "Loopback host:port")
	name := flag.String("name", "ca.srvs.test.internal", "Expected CA identity")
	root := flag.String("root", "", "Disposable root certificate")
	cert := flag.String("cert", "", "Optional client certificate chain")
	key := flag.String("key", "", "Optional client key")
	path := flag.String("path", "/health", "API path")
	body := flag.String("body", "", "JSON request file; empty selects GET")
	flag.Parse()
	fail := func(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	pem, err := os.ReadFile(*root)
	if err != nil {
		fail(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		fail(fmt.Errorf("invalid disposable root"))
	}
	config := &tls.Config{RootCAs: pool, ServerName: *name, MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	if *cert != "" {
		identity, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			fail(err)
		}
		config.Certificates = []tls.Certificate{identity}
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: config}}
	method := "GET"
	var data []byte
	if *body != "" {
		method = "POST"
		data, err = os.ReadFile(*body)
		if err != nil {
			fail(err)
		}
	}
	request, err := http.NewRequest(method, "https://"+*address+*path, bytes.NewReader(data))
	if err != nil {
		fail(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		fail(err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		fail(err)
	}
	peer := response.TLS.PeerCertificates[0]
	public, ok := peer.PublicKey.(*mldsa.PublicKey)
	if !ok || public.Parameters() != mldsa.MLDSA87() || peer.SignatureAlgorithm != x509.MLDSA87 {
		fail(fmt.Errorf("CA endpoint is not ML-DSA-87"))
	}
	if peer.NotAfter.Sub(peer.NotBefore) != 24*time.Hour {
		fail(fmt.Errorf("CA endpoint validity is not exactly 24 hours"))
	}
	proof := map[string]any{"status": response.StatusCode, "body": string(payload),
		"endpoint_key": public.Parameters().String(), "endpoint_signature": peer.SignatureAlgorithm.String(),
		"endpoint_validity_seconds": peer.NotAfter.Sub(peer.NotBefore).Seconds(),
		"tls": response.TLS.Version, "cipher": tls.CipherSuiteName(response.TLS.CipherSuite),
		"mutual": *cert != ""}
	if err := json.NewEncoder(os.Stdout).Encode(proof); err != nil {
		fail(err)
	}
}
