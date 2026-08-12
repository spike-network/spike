package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

const connectUDPPath = "/.well-known/masque/udp/{target_host}/{target_port}/"

type connectionIDKey struct{}

type referenceProxy struct {
	username string
	password string
	udp      masque.Proxy
}

func main() {
	var bind, certFile, keyFile, clientCAFile, username, password, tcpEcho, udpEcho string
	flag.StringVar(&bind, "bind", "127.0.0.1:0", "UDP address to listen on")
	flag.StringVar(&certFile, "cert", "", "TLS server certificate")
	flag.StringVar(&keyFile, "key", "", "TLS server private key")
	flag.StringVar(&clientCAFile, "client-ca", "", "PEM CA required for client certificates")
	flag.StringVar(&username, "username", "", "optional Basic authentication username")
	flag.StringVar(&password, "password", "", "optional Basic authentication password")
	flag.StringVar(&tcpEcho, "tcp-echo", "", "optional TCP echo address for container tests")
	flag.StringVar(&udpEcho, "udp-echo", "", "optional UDP echo address for container tests")
	flag.Parse()

	if certFile == "" || keyFile == "" {
		flag.Usage()
		os.Exit(2)
	}
	if tcpEcho != "" {
		go serveTCPEcho(tcpEcho)
	}
	if udpEcho != "" {
		go serveUDPEcho(udpEcho)
	}

	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("load server identity: %v", err)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS13,
	}
	if clientCAFile != "" {
		pem, err := os.ReadFile(clientCAFile)
		if err != nil {
			log.Fatalf("read client CA: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			log.Fatal("client CA contains no certificates")
		}
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		tlsConfig.ClientCAs = pool
	}

	proxy := &referenceProxy{username: username, password: password}
	defer proxy.udp.Close()
	var connectionSequence atomic.Uint64
	server := http3.Server{
		Addr:            bind,
		TLSConfig:       http3.ConfigureTLSConfig(tlsConfig),
		EnableDatagrams: true,
		Handler:         proxy,
		Logger:          slog.Default(),
		ConnContext: func(ctx context.Context, connection *quic.Conn) context.Context {
			id := connectionSequence.Add(1)
			log.Printf("connection opened id=%d remote=%s", id, connection.RemoteAddr())
			return context.WithValue(ctx, connectionIDKey{}, id)
		},
	}
	log.Printf("listening on %s", bind)
	serveError := make(chan error, 1)
	go func() { serveError <- server.ListenAndServe() }()
	shutdown, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	select {
	case err := <-serveError:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serve HTTP/3: %v", err)
		}
	case <-shutdown.Done():
		log.Printf("shutdown requested")
		if err := server.Close(); err != nil {
			log.Printf("close HTTP/3 server: %v", err)
		}
		if err := <-serveError; err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serve HTTP/3: %v", err)
		}
	}
}

func serveTCPEcho(address string) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		log.Fatalf("listen TCP echo: %v", err)
	}
	log.Printf("TCP echo listening on %s", address)
	for {
		connection, err := listener.Accept()
		if err != nil {
			log.Printf("accept TCP echo: %v", err)
			return
		}
		go func() {
			defer connection.Close()
			_, _ = io.Copy(connection, connection)
		}()
	}
}

func serveUDPEcho(address string) {
	connection, err := net.ListenPacket("udp", address)
	if err != nil {
		log.Fatalf("listen UDP echo: %v", err)
	}
	log.Printf("UDP echo listening on %s", address)
	buffer := make([]byte, 65535)
	for {
		length, peer, err := connection.ReadFrom(buffer)
		if err != nil {
			log.Printf("read UDP echo: %v", err)
			return
		}
		if _, err := connection.WriteTo(buffer[:length], peer); err != nil {
			log.Printf("write UDP echo: %v", err)
			return
		}
	}
}

func (p *referenceProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	connectionID, _ := r.Context().Value(connectionIDKey{}).(uint64)
	if !p.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="interop"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		log.Printf("request rejected connection=%d protocol=%s", connectionID, r.Proto)
		return
	}

	if r.Proto == "connect-udp" {
		p.serveConnectUDP(w, r, connectionID)
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
		return
	}
	p.serveConnectTCP(w, r, connectionID)
}

func (p *referenceProxy) authorized(r *http.Request) bool {
	if p.username == "" {
		return true
	}
	header := r.Header.Get("Proxy-Authorization")
	encoded, ok := strings.CutPrefix(header, "Basic ")
	if !ok {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	usernameMatch := subtle.ConstantTimeCompare([]byte(username), []byte(p.username))
	passwordMatch := subtle.ConstantTimeCompare([]byte(password), []byte(p.password))
	return usernameMatch&passwordMatch == 1
}

func (p *referenceProxy) serveConnectUDP(w http.ResponseWriter, r *http.Request, connectionID uint64) {
	template, err := uritemplate.New(fmt.Sprintf("https://%s%s", r.Host, connectUDPPath))
	if err != nil {
		http.Error(w, "invalid proxy authority", http.StatusBadRequest)
		return
	}
	request, err := masque.ParseProxyRequest(r, template)
	if err != nil {
		var parseError *masque.ProxyRequestParseError
		if errors.As(err, &parseError) {
			w.WriteHeader(parseError.HTTPStatus)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		log.Printf("CONNECT-UDP rejected connection=%d error=%v", connectionID, err)
		return
	}
	log.Printf("CONNECT-UDP accepted connection=%d target=%s", connectionID, request.Target)
	if err := p.udp.Proxy(w, request); err != nil {
		log.Printf("CONNECT-UDP failed connection=%d target=%s error=%v", connectionID, request.Target, err)
	}
}

func (p *referenceProxy) serveConnectTCP(w http.ResponseWriter, r *http.Request, connectionID uint64) {
	target := r.Host
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		http.Error(w, "target unavailable", http.StatusBadGateway)
		log.Printf("CONNECT rejected connection=%d target=%s error=%v", connectionID, target, err)
		return
	}
	defer upstream.Close()

	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "HTTP/3 stream unavailable", http.StatusInternalServerError)
		return
	}
	stream := streamer.HTTPStream()
	w.WriteHeader(http.StatusOK)
	log.Printf("CONNECT accepted connection=%d target=%s", connectionID, target)

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, stream)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(stream, upstream)
		_ = stream.Close()
		done <- struct{}{}
	}()
	<-done
	_ = upstream.Close()
	<-done
}
