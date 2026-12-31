package proxy_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/mmartinez/postern/internal/broker"
	"github.com/mmartinez/postern/internal/proxy"
)

// goproxy relays an accepted upgrade as a raw tunnel, and since v1.9.5 deletes
// every header the client names in Connection. Both happen after the broker
// injects the credential, so these tests send the headers an agent would use to
// abuse them.

const (
	upgradeSecret = "not-a-real-credential"
	tunnelBanner  = "tunnel open"
)

// brokeredTunnel is a MITM tunnel through a proxy that injects upgradeSecret,
// to an upstream that accepts every upgrade it is offered and otherwise
// reflects the Authorization header it received.
type brokeredTunnel struct {
	*mitmTunnel
	target string
	// seen holds the headers of the last request the upstream received.
	seen atomic.Pointer[http.Header]
}

func openBrokeredTunnel(t *testing.T) *brokeredTunnel {
	t.Helper()
	bt := &brokeredTunnel{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Clone()
		bt.seen.Store(&h)
		if h.Get("Upgrade") == "" || h.Get("Connection") == "" {
			_, _ = io.WriteString(w, h.Get("Authorization"))
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+h.Get("Upgrade")+"\r\n\r\n"+tunnelBanner)
	}))
	t.Cleanup(upstream.Close)

	root := fixtureCA(t)
	p, err := proxy.New(proxy.Config{
		CA:          root,
		Minter:      fixtureMinter(t, root),
		Logger:      slog.New(slog.DiscardHandler),
		UpstreamTLS: upstreamTLS(t, upstream),
		PreUpstreamHandler: func(r *http.Request) *http.Response {
			r.Header.Set("Authorization", "Bearer "+upgradeSecret)
			*r = *r.WithContext(broker.WithInjectedCredentials(r.Context(), upgradeSecret))
			return nil
		},
	})
	require.NoError(t, err)
	bt.target = strings.TrimPrefix(upstream.URL, "https://")
	bt.mitmTunnel = openMITMTunnel(t, startProxy(t, p), bt.target, root)
	return bt
}

func (bt *brokeredTunnel) get(t *testing.T, headers string) (int, string) {
	t.Helper()
	return bt.roundTrip(t, "GET /v1/echo HTTP/1.1\r\nHost: "+bt.target+"\r\n"+headers+"\r\n")
}

// TestRedTeam_Upgrade_OnlyWebSocketIsOffered pins that an agent cannot open any
// other raw tunnel to a brokered host, where the scrubber never sees the
// response. The headers belonging to a dropped upgrade go with it.
func TestRedTeam_Upgrade_OnlyWebSocketIsOffered(t *testing.T) {
	t.Parallel()

	const h2cSettings = "HTTP2-Settings: AAMAAABkAAQAAP__\r\n"
	for _, tc := range []struct {
		name, headers string
		offered       []string
	}{
		{"custom protocol", "Connection: Upgrade\r\nUpgrade: probe/1\r\n", nil},
		{"h2c", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n" + h2cSettings, nil},
		{"websocket without Connection", "Upgrade: websocket\r\n", nil},
		{"h2c listed after websocket", "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: websocket, h2c\r\n" + h2cSettings, []string{"websocket"}},
		{"h2c on a second line", "Connection: Upgrade\r\nConnection: HTTP2-Settings\r\nUpgrade: websocket\r\nUpgrade: h2c\r\n" + h2cSettings, []string{"websocket"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bt := openBrokeredTunnel(t)
			status, body := bt.get(t, tc.headers)
			require.Equal(t, tc.offered, bt.seen.Load().Values("Upgrade"))
			require.Empty(t, bt.seen.Load().Values("HTTP2-Settings"))
			if tc.offered == nil {
				require.Equal(t, http.StatusOK, status)
				require.Equal(t, "Bearer <redacted>", body)
			}
		})
	}
}

// TestRedTeam_Connection_CannotStripInjectedCredential pins that naming the
// credential header in Connection does not turn a brokered request into an
// unauthenticated one.
func TestRedTeam_Connection_CannotStripInjectedCredential(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, headers string }{
		{"plain request", "Connection: close, Authorization\r\n"},
		{"websocket request", "Connection: Upgrade, Authorization\r\nUpgrade: websocket\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			bt := openBrokeredTunnel(t)
			_, _ = bt.get(t, tc.headers)
			require.Equal(t, "Bearer "+upgradeSecret, bt.seen.Load().Get("Authorization"))
		})
	}
}

func TestUpgrade_WebSocketIsRelayed(t *testing.T) {
	t.Parallel()

	bt := openBrokeredTunnel(t)
	status, _ := bt.get(t, "Connection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n")
	require.Equal(t, http.StatusSwitchingProtocols, status)
	banner := make([]byte, len(tunnelBanner))
	_, err := io.ReadFull(bt.br, banner)
	require.NoError(t, err)
	require.Equal(t, tunnelBanner, string(banner))
}
