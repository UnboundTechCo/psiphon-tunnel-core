package psiphon

import (
	"crypto/subtle"
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	socks "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/goptlib"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
)

func newSocksProxy(config *Config, tunneler Tunneler, listener net.Listener) *SocksProxy {
	socksListener := socks.NewSocksListener(listener)
	socksListener.SetUsernamePasswordAuthRequired(func(remoteAddr net.Addr) bool {
		if remoteAddr == nil {
			return localProxyAuthRequired(config)
		}
		return localProxyAuthRequiredForClient(config, remoteAddr.String())
	})
	socksListener.SetUsernamePasswordValidator(func(username, password string) bool {
		if !localProxyAuthRequired(config) {
			return true
		}
		return subtle.ConstantTimeCompare([]byte(username), []byte(config.LocalProxyUsername)) == 1 &&
			subtle.ConstantTimeCompare([]byte(password), []byte(config.LocalProxyPassword)) == 1
	})
	proxy := &SocksProxy{
		config:                 config,
		tunneler:               tunneler,
		listener:               socksListener,
		serveWaitGroup:         new(sync.WaitGroup),
		openConns:              common.NewConns[net.Conn](),
		stopListeningBroadcast: make(chan struct{}),
	}
	proxy.serveWaitGroup.Add(1)
	go proxy.serve()
	if config.UseUnixDomainSockets {
		NoticeListeningSocksProxyUnixPath(config.LocalSocksProxyUnixPath)
	} else {
		NoticeListeningSocksProxyPort(proxy.listener.Addr().(*net.TCPAddr).Port)
	}
	return proxy
}

func newHttpProxy(config *Config, tunneler Tunneler, listener net.Listener) *HttpProxy {
	tunneledDialer := func(_, addr string) (net.Conn, error) {
		return tunneler.Dial(addr, nil)
	}
	directDialer := func(_, addr string) (net.Conn, error) {
		return tunneler.DirectDial(addr)
	}
	p := config.GetParameters().Get()
	responseHeaderTimeout := p.Duration(parameters.HTTPProxyOriginServerTimeout)
	maxIdleConnsPerHost := p.Int(parameters.HTTPProxyMaxIdleConnectionsPerHost)
	httpProxyTunneledRelay := &http.Transport{
		Dial: tunneledDialer, MaxIdleConnsPerHost: maxIdleConnsPerHost,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}
	urlProxyTunneledRelay := &http.Transport{
		Dial: tunneledDialer, MaxIdleConnsPerHost: maxIdleConnsPerHost,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}
	urlProxyTunneledClient := &http.Client{Transport: urlProxyTunneledRelay, Jar: nil}
	urlProxyDirectRelay := &http.Transport{
		Dial: directDialer, MaxIdleConnsPerHost: maxIdleConnsPerHost,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}
	urlProxyDirectClient := &http.Client{Transport: urlProxyDirectRelay, Jar: nil}
	var proxyIP string
	var proxyPort int
	if !config.UseUnixDomainSockets {
		var proxyPortString string
		proxyIP, proxyPortString, _ = net.SplitHostPort(listener.Addr().String())
		proxyPort, _ = strconv.Atoi(proxyPortString)
	}
	proxy := &HttpProxy{
		config: config, tunneler: tunneler, listener: listener,
		serveWaitGroup:         new(sync.WaitGroup),
		httpProxyTunneledRelay: httpProxyTunneledRelay,
		urlProxyTunneledRelay:  urlProxyTunneledRelay,
		urlProxyTunneledClient: urlProxyTunneledClient,
		urlProxyDirectRelay:    urlProxyDirectRelay,
		urlProxyDirectClient:   urlProxyDirectClient,
		responseHeaderTimeout:  responseHeaderTimeout,
		openConns:              common.NewConns[net.Conn](),
		stopListeningBroadcast: make(chan struct{}),
		listenIP:               proxyIP, listenPort: proxyPort,
	}
	proxy.serveWaitGroup.Add(1)
	go proxy.serve()
	if config.UseUnixDomainSockets {
		NoticeListeningHttpProxyUnixPath(config.LocalHttpProxyUnixPath)
	} else {
		NoticeListeningHttpProxyPort(proxy.listenPort)
	}
	return proxy
}
