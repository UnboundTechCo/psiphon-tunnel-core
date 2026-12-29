package psiphon

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

type mixedDirectTunneler struct{}

func (*mixedDirectTunneler) Dial(remoteAddr string, _ net.Conn) (net.Conn, error) {
	return net.Dial("tcp", remoteAddr)
}

func (*mixedDirectTunneler) DirectDial(remoteAddr string) (net.Conn, error) {
	return net.Dial("tcp", remoteAddr)
}

func (*mixedDirectTunneler) SignalComponentFailure() {}

func TestMixedProxySupportsHTTPAndSOCKS(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("mixed"))
	}))
	defer server.Close()

	config := &Config{
		LocalSocksProxyPort: 0,
		LocalHttpProxyPort:  0,
	}
	proxy, err := NewMixedProxy(config, &mixedDirectTunneler{}, "127.0.0.1")
	if err != nil {
		t.Fatalf("NewMixedProxy failed: %v", err)
	}
	defer proxy.Close()

	proxyURL := &url.URL{
		Scheme: "http",
		Host:   proxy.listener.Addr().String(),
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("HTTP request through mixed proxy failed: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || string(body) != "mixed" {
		t.Fatalf("unexpected HTTP response: body=%q err=%v", body, err)
	}

	serverAddr := server.Listener.Addr().(*net.TCPAddr)
	conn, err := net.DialTimeout("tcp", proxy.listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial mixed proxy failed: %v", err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("SOCKS handshake write failed: %v", err)
	}
	handshake := make([]byte, 2)
	if _, err = io.ReadFull(conn, handshake); err != nil || handshake[0] != 5 || handshake[1] != 0 {
		t.Fatalf("unexpected SOCKS handshake: %v %v", handshake, err)
	}
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(request[8:], uint16(serverAddr.Port))
	if _, err = conn.Write(request); err != nil {
		t.Fatalf("SOCKS request write failed: %v", err)
	}
	reply := make([]byte, 10)
	if _, err = io.ReadFull(conn, reply); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("unexpected SOCKS reply: %v %v", reply, err)
	}
	if _, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: " +
		net.JoinHostPort("127.0.0.1", strconv.Itoa(serverAddr.Port)) +
		"\r\n\r\n")); err != nil {
		t.Fatalf("SOCKS HTTP request write failed: %v", err)
	}
	responseBytes := make([]byte, 256)
	n, err := conn.Read(responseBytes)
	if err != nil || n == 0 {
		t.Fatalf("SOCKS HTTP response read failed: n=%d err=%v", n, err)
	}
	if !containsHTTPStatus(responseBytes[:n], "200 OK") {
		t.Fatalf("unexpected SOCKS HTTP response: %q", responseBytes[:n])
	}
}

func containsHTTPStatus(response []byte, status string) bool {
	for i := 0; i+len(status) <= len(response); i++ {
		if string(response[i:i+len(status)]) == status {
			return true
		}
	}
	return false
}
