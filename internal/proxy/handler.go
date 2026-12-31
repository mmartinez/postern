package proxy

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/elazarl/goproxy"
	"golang.org/x/net/http/httpguts"

	"github.com/mmartinez/postern/internal/broker"
	"github.com/mmartinez/postern/internal/identity"
	"github.com/mmartinez/postern/internal/logging"
)

// badGatewayBody is the stage-independent body returned to the client. It is
// kept identical to broker.failClosedBody so a hostile agent cannot tell a
// panic from a resolve/inject failure; the specific cause is logged instead.
const badGatewayBody = "postern: bad gateway\n"

// bad502 builds an http.Response that goproxy returns to the client without
// dialling upstream. The body is generic (see badGatewayBody); the caller logs
// the specific cause.
//
// This is intentionally identical to broker.failClosed — the broker owns the
// same fail-closed shape but must not import this package. If you change that
// shape, change both.
func bad502(req *http.Request) *http.Response {
	return &http.Response{
		Status:        http.StatusText(http.StatusBadGateway),
		StatusCode:    http.StatusBadGateway,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       req,
		Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(badGatewayBody)),
		ContentLength: int64(len(badGatewayBody)),
	}
}

// installInnerGuard binds every inner MITM request to the full CONNECT
// authority (host AND port) stashed by the CONNECT handler in ctx.UserData
// (goproxy copies that slot onto each inner request's fresh ProxyCtx).
// goproxy rebuilds only relative-form inner URLs against the tunnel
// authority; an absolute-form inner request keeps its own URL host, and a
// cross-scheme one can leave req.URL nil. Without this guard such requests
// would be forwarded under passthrough policy or panic the logging handler,
// so both fail closed with the generic 502.
func installInnerGuard(gp *goproxy.ProxyHttpServer, logger *slog.Logger) {
	gp.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		t, ok := ctx.UserData.(*tunnel)
		if !ok || t.authority == "" {
			// Not an intercepted tunnel (plain HTTP proxying leaves UserData
			// unset); nothing to bind.
			return req, nil
		}
		authority := t.authority
		if req.URL == nil {
			logger.Info("rejecting malformed inner request",
				slog.Int64("session", ctx.Session),
				slog.String("method", req.Method),
				slog.String("authority", authority),
			)
			return req, bad502(req) //nolint:bodyclose // goproxy owns the synthetic body
		}
		// Full-authority comparison (host AND port): a port-stripped match
		// would let an absolute-form inner request for api.example:8443 ride
		// an api.example:443 tunnel and collect its credential. goproxy
		// v1.9.2+ builds origin-form URLs from the inner Host header, which
		// clients send without the default port, so a missing port is the
		// scheme's default: the port goproxy will actually dial. A plaintext
		// request inside a :443 tunnel is scheme http and dials :80.
		reqHost := strings.ToLower(req.URL.Host)
		if req.URL.Port() == "" {
			port := "443"
			if req.URL.Scheme == "http" {
				port = "80"
			}
			reqHost = net.JoinHostPort(strings.ToLower(req.URL.Hostname()), port)
		}
		if reqHost != authority {
			logger.Info("rejecting non-brokered inner host",
				slog.Int64("session", ctx.Session),
				slog.String("method", req.Method),
				slog.String("host", reqHost),
				slog.String("authority", authority),
			)
			return req, bad502(req) //nolint:bodyclose // goproxy owns the synthetic body
		}
		return req, nil
	})
}

// installConnectionGuard stops an agent from using Connection and Upgrade to
// get around the broker. goproxy acts on both headers after the credential is
// injected: it deletes every header Connection names, which would drop the
// credential, and it relays an accepted upgrade as a raw tunnel, which the
// response scrubber cannot read. Deleting the named headers here, before the
// injection, leaves goproxy nothing to act on. WebSocket is the only upgrade
// offered upstream, whatever else the agent listed.
func installConnectionGuard(gp *goproxy.ProxyHttpServer) {
	gp.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		websocket := httpguts.HeaderValuesContainsToken(req.Header["Connection"], "upgrade") &&
			httpguts.HeaderValuesContainsToken(req.Header["Upgrade"], "websocket")
		for _, names := range req.Header["Connection"] {
			for name := range strings.SplitSeq(names, ",") {
				req.Header.Del(strings.TrimSpace(name))
			}
		}
		req.Header.Del("Connection")
		req.Header.Del("Upgrade")
		if websocket {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}
		return req, nil
	})
}

// installConnectionErrHandler wires goproxy's ConnectionErrHandler so every
// connection-level failure surfaces the constant anti-oracle body. Without
// it goproxy's httpError writes the raw err.Error() to the client socket —
// for a tunnel-dial failure that is a parseable 502 whose body names
// internal addresses and OS error text: a network-topology oracle for a
// hostile agent.
//
// goproxy also invokes the handler mid-tunnel on hijacked byte streams
// (copy errors after the 200 Connection established frame is out), so the
// hijacked branch mirrors goproxy's raw HTTP/1.1 frame shape with the
// constant body, ignores write errors, and never assumes the peer still
// speaks HTTP.
func installConnectionErrHandler(gp *goproxy.ProxyHttpServer, logger *slog.Logger) {
	gp.ConnectionErrHandler = func(w io.Writer, ctx *goproxy.ProxyCtx, err error) {
		if ctx != nil && ctx.Req != nil && tunnelMustClose(ctx.Req) {
			if conn, ok := w.(io.Closer); ok {
				_ = conn.Close()
			}
			return
		}
		host := ""
		if ctx != nil && ctx.Req != nil && ctx.Req.URL != nil {
			host = ctx.Req.URL.Host
		}
		logger.Debug("upstream connection error",
			slog.String("host", host),
			slog.Any("err", err),
		)
		switch rw := w.(type) {
		case http.ResponseWriter:
			// Same shape http.Error produces, minus the extra newline —
			// the body must stay byte-identical to badGatewayBody.
			rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
			rw.Header().Set("X-Content-Type-Options", "nosniff")
			rw.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(rw, badGatewayBody)
		case interface{ ResponseWriter() http.ResponseWriter }:
			// goproxy's HTTP/2 tunnel path wraps the stream; unwrap it so
			// the client still gets a real HTTP response object.
			http.Error(rw.ResponseWriter(), badGatewayBody, http.StatusBadGateway)
		default:
			// Hijacked raw stream (tunnel dial failure, mid-tunnel copy
			// error). Same frame goproxy's httpError raw branch emits, but
			// with the constant body.
			frame := fmt.Sprintf(
				"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
				len(badGatewayBody), badGatewayBody,
			)
			_, _ = io.WriteString(w, frame)
		}
	}
}

// installPreUpstream wires the user-supplied PreUpstreamHandler into the
// goproxy request chain. A nil hook installs nothing (passthrough). A
// non-nil hook runs under a recover() so a bug or attacker-induced panic
// surfaces as 502 with no upstream contact — fail closed.
func installPreUpstream(gp *goproxy.ProxyHttpServer, logger *slog.Logger, hook func(*http.Request) *http.Response) {
	if hook == nil {
		return
	}
	gp.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (r *http.Request, resp *http.Response) {
		if t, ok := ctx.UserData.(*tunnel); ok && t.hangup != nil {
			// The hook may replace req.Body, so the copy is what goes upstream.
			req = req.WithContext(broker.WithHangupWatch(req.Context(), t.hangup.WatchHangup))
		}
		r = req
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("proxy hook panic",
					slog.String("host", req.URL.Host),
					slog.String("path", req.URL.Path),
					slog.Any("recover", rec),
				)
				r = nil
				// goproxy closes the response body after writing it
				// to the client, so bodyclose's complaint here would
				// double-close. Annotate inline.
				resp = bad502(req) //nolint:bodyclose // goproxy owns the synthetic body
			}
		}()
		if out := hook(req); out != nil {
			r = nil
			resp = out
		}
		return r, resp
	})
}

// sensitiveHeaders is the canonical set of header names whose values must
// never appear in audit output: Authorization, Cookie,
// Set-Cookie, and any token-bearing vendor header (x-api-key, x-amz-security-
// token, etc); we keep this list short and rely on prefix matching for the
// vendor family rather than enumerate every product header.
var sensitiveHeaders = map[string]struct{}{
	"Authorization":       {},
	"Proxy-Authorization": {},
	"Cookie":              {},
	"Set-Cookie":          {},
}

// redactionValue is what postern substitutes for a sensitive header value
// in slog output. It's a constant string so log scrapers can pattern-match.
const redactionValue = "<redacted>"

// installHandlers wires request and response logging handlers onto gp. The
// handlers emit a single slog line per request with the destination host,
// method, and path; sensitive headers are flattened to a redacted summary.
// The body is never read or logged.
func installHandlers(gp *goproxy.ProxyHttpServer, logger *slog.Logger) {
	gp.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		logger.Info("proxy request",
			slog.String("agent", requestAgent(req)),
			slog.Int64("session", ctx.Session),
			slog.String("method", req.Method),
			slog.String("host", req.URL.Host),
			slog.String("path", req.URL.Path),
			slog.Any("headers", redactHeaders(req.Header)),
		)
		return req, nil
	})

	gp.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil {
			return nil
		}
		// One log call per response. In info/debug this is the
		// per-stage "proxy response" record operators expect; in quiet
		// mode it is the single per-request lifecycle line the summary
		// wrapper lets through despite the Warn-level inner filter.
		// resp.Request.Context() is the request-scoped ctx so any future
		// trace/correlation handler can read it.
		logging.Summary(resp.Request.Context(), logger, "proxy response",
			slog.String("agent", requestAgent(resp.Request)),
			slog.Int64("session", ctx.Session),
			slog.String("method", resp.Request.Method),
			slog.String("host", resp.Request.URL.Host),
			slog.Int("status", resp.StatusCode),
		)
		return resp
	})
}

func requestAgent(req *http.Request) string {
	if p := identity.FromContext(req.Context()); p != nil {
		return p.Name()
	}
	return ""
}

// installResponseScrubber wires the response-path credential filter onto gp.
// It runs before the logging handler so the log line describes the response
// the agent actually receives.
//
// When the scrub is disabled, nothing is installed at all, so the opt-out
// costs the response path no work at all rather than running a filter that
// then declines to filter.
func installResponseScrubber(gp *goproxy.ProxyHttpServer, logger *slog.Logger, enabled bool) {
	if !enabled || logger == nil {
		return
	}
	gp.OnResponse().DoFunc(func(resp *http.Response, _ *goproxy.ProxyCtx) *http.Response {
		return scrubResponse(resp, logger)
	})
}

// redactHeaders returns a header map suitable for logging: sensitive entries
// are replaced with redactionValue and a list of non-sensitive headers is
// preserved verbatim. The original headers are never mutated.
func redactHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		if isSensitive(k) {
			out[k] = redactionValue
			continue
		}
		out[k] = strings.Join(vs, ",")
	}
	return out
}

// isSensitive returns true when name should be redacted. Matching is
// case-insensitive and prefix-based for the "x-*-key" / "x-*-token" /
// "x-*-secret" vendor families so future SDKs we haven't named explicitly
// still get redacted by default.
func isSensitive(name string) bool {
	canon := http.CanonicalHeaderKey(name)
	if _, ok := sensitiveHeaders[canon]; ok {
		return true
	}
	lower := strings.ToLower(canon)
	switch {
	case strings.HasPrefix(lower, "x-api-"):
		return true
	case strings.HasPrefix(lower, "x-auth-"):
		return true
	case strings.HasSuffix(lower, "-key"):
		return true
	case strings.HasSuffix(lower, "-token"):
		return true
	case strings.HasSuffix(lower, "-secret"):
		return true
	}
	return false
}
