package masque_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/stretchr/testify/require"
	"github.com/yosida95/uritemplate/v3"
)

func scaleDuration(d time.Duration) time.Duration {
	if os.Getenv("CI") != "" {
		return 5 * d
	}
	return d
}

type wrappedResponseWriter struct{ http.ResponseWriter }

func (w *wrappedResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// newRequest creates a server-side CONNECT-UDP request.
func newRequest(target string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Method = http.MethodConnect
	req.Proto = "connect-udp"
	req.Header.Add("Capsule-Protocol", "?1")
	req.URL.Scheme = ""
	req.URL.Host = ""
	return req
}

func TestProxyCloseProxiedConn(t *testing.T) {
	clientConn, serverConn := newConnPair(t)
	serverPort := serverConn.LocalAddr().(*net.UDPAddr).Port
	template := uritemplate.MustNew(fmt.Sprintf("https://localhost:%d/masque?h={target_host}&p={target_port}", serverPort))

	p := masque.Proxy{}
	mux := http.NewServeMux()
	mux.HandleFunc("/masque", func(w http.ResponseWriter, r *http.Request) {
		req, err := masque.ParseProxyRequest(r, template)
		if err != nil {
			t.Logf("error parsing request: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err = p.Proxy(r.Context(), w, req); err != nil {
			t.Error(err)
		}
	})
	server := &http3.Server{
		Handler:         mux,
		EnableDatagrams: true,
	}
	defer server.Close()
	go server.ServeQUICConn(serverConn)

	tr := &http3.Transport{
		EnableDatagrams: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reqStr, err := tr.NewClientConn(clientConn).OpenRequestStream(ctx)
	require.NoError(t, err)

	targetConn := newUDPConnLocalhost(t)
	req, err := http.NewRequest(http.MethodConnect, fmt.Sprintf("https://localhost:%d/masque?h=localhost&p=%d", serverPort, targetConn.LocalAddr().(*net.UDPAddr).Port), nil)
	require.NoError(t, err)
	req.Proto = "connect-udp"
	req.Header.Set(http3.CapsuleProtocolHeader, "?1")
	require.NoError(t, reqStr.SendRequestHeader(req))
	hdr, err := reqStr.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, hdr.StatusCode)
	require.Equal(t, "?1", hdr.Header.Get(http3.CapsuleProtocolHeader))

	// Check proxy-status header
	proxyStatus := hdr.Header.Get("Proxy-Status")
	hostPart := fmt.Sprintf(`"localhost:%d";`, serverPort)
	require.Equal(t, hostPart, proxyStatus[:len(hostPart)])
	nextHop := fmt.Sprintf(`;next-hop="%s"`, targetConn.LocalAddr().String())
	require.Contains(t, proxyStatus, nextHop)

	// we don't use reqStr.SendDatagram(), because we want to be able to send datagrams for this stream after we've closed it
	sendDatagram := func(t *testing.T, b []byte) {
		t.Helper()
		data := quicvarint.Append(nil, uint64(reqStr.StreamID()/4)) // quarter stream ID
		data = append(data, byte(0))                                // context ID
		require.NoError(t, clientConn.SendDatagram(append(data, b...)))
	}

	sendDatagram(t, []byte("foo"))

	b := make([]byte, 100)
	targetConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := targetConn.ReadFrom(b)
	require.NoError(t, err)
	require.Equal(t, []byte("foo"), b[:n])
	require.NoError(t, reqStr.Close())

	// make sure the stream is recognized as closed by the proxy
	time.Sleep(scaleDuration(20 * time.Millisecond))

	sendDatagram(t, []byte("bar"))

	// make sure that the "bar" datagram didn't get proxied
	targetConn.SetReadDeadline(time.Now().Add(scaleDuration(25 * time.Millisecond)))
	_, _, err = targetConn.ReadFrom(b)
	require.Error(t, err)
}

func TestProxyBadPort(t *testing.T) {
	p := masque.Proxy{}
	r := newRequest("https://localhost:1234/masque?h=localhost&p=70000") // invalid port number
	req, err := masque.ParseProxyRequest(r, uritemplate.MustNew("https://localhost:1234/masque?h={target_host}&p={target_port}"))
	require.NoError(t, err)
	rec := httptest.NewRecorder()

	require.ErrorContains(t, p.Proxy(context.Background(), rec, req), "invalid port")
	require.Equal(t, http.StatusBadRequest, rec.Code)

	proxyStatus := rec.Header().Get("Proxy-Status")
	hostPart := `"localhost:1234";`
	require.Equal(t, hostPart, proxyStatus[:len(hostPart)])
	require.Contains(t, proxyStatus, ";details=")
	require.Contains(t, proxyStatus, "invalid port")
	require.NotContains(t, proxyStatus, ";error=")
}

func TestProxyNXDOMAIN(t *testing.T) {
	p := masque.Proxy{}
	r := newRequest("https://localhost:1234/masque?h=nxdomain.test&p=12345") // invalid port number
	req, err := masque.ParseProxyRequest(r, uritemplate.MustNew("https://localhost:1234/masque?h={target_host}&p={target_port}"))
	require.NoError(t, err)
	rec := httptest.NewRecorder()

	require.ErrorContains(t, p.Proxy(context.Background(), rec, req), "no such host")
	require.Equal(t, http.StatusBadGateway, rec.Code)

	proxyStatus := rec.Header().Get("Proxy-Status")
	hostPart := `"localhost:1234";`
	require.Equal(t, hostPart, proxyStatus[:len(hostPart)])
	require.Contains(t, proxyStatus, `;error="dns_error"`)
	require.Contains(t, proxyStatus, `;rcode="Negative response"`)
	require.Contains(t, proxyStatus, "details=")
	require.Contains(t, proxyStatus, "no such host")
}

func TestProxyingCanceledContext(t *testing.T) {
	p := masque.Proxy{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	r := newRequest("https://localhost:1234/masque?h=localhost&p=1234")
	req, err := masque.ParseProxyRequest(r, uritemplate.MustNew("https://localhost:1234/masque?h={target_host}&p={target_port}"))
	require.NoError(t, err)

	t.Run("proxying", func(t *testing.T) {
		rec := httptest.NewRecorder()
		require.ErrorIs(t, p.Proxy(ctx, rec, req), context.Canceled)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("proxying connected socket", func(t *testing.T) {
		rec := httptest.NewRecorder()
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		require.ErrorIs(t, p.ProxyConnectedSocket(ctx, rec, req, conn), context.Canceled)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
}

func TestProxyRequiresHTTP3(t *testing.T) {
	p := masque.Proxy{}
	r := newRequest("https://localhost:1234/masque?h=localhost&p=1234")
	req, err := masque.ParseProxyRequest(r, uritemplate.MustNew("https://localhost:1234/masque?h={target_host}&p={target_port}"))
	require.NoError(t, err)

	t.Run("proxying", func(t *testing.T) {
		rec := httptest.NewRecorder()
		require.EqualError(t, p.Proxy(context.Background(), rec, req), "masque: not an HTTP/3 ResponseWriter")
		require.Equal(t, http.StatusInternalServerError, rec.Code)
		require.Empty(t, rec.Header().Get(http3.CapsuleProtocolHeader))
	})

	t.Run("proxying connected socket", func(t *testing.T) {
		rec := httptest.NewRecorder()
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		err = p.ProxyConnectedSocket(context.Background(), &wrappedResponseWriter{rec}, req, conn)
		require.EqualError(t, err, "masque: not an HTTP/3 ResponseWriter")
		require.Equal(t, http.StatusInternalServerError, rec.Code)
		require.Empty(t, rec.Header().Get(http3.CapsuleProtocolHeader))
		require.ErrorIs(t, conn.Close(), net.ErrClosed)
	})
}
