package psiphon

import (
	"bufio"
	"net"
	"sync"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
)

type mixedProxy struct {
	listener net.Listener
	socks    *SocksProxy
	http     *HttpProxy
	socksIn  *muxListener
	httpIn   *muxListener
	acceptWG sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
}

type muxListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (l *muxListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *muxListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *muxListener) Addr() net.Addr { return l.addr }

// NewMixedProxy creates one TCP listener that accepts HTTP and SOCKS4/5 clients.
func NewMixedProxy(config *Config, tunneler Tunneler, listenIP string) (*mixedProxy, error) {
	listener, portInUse, err := makeLocalProxyListener(
		listenIP, config.LocalSocksProxyPort)
	if err != nil {
		if portInUse {
			NoticeSocksProxyPortInUse(config.LocalSocksProxyPort)
			NoticeHttpProxyPortInUse(config.LocalHttpProxyPort)
		}
		return nil, errors.Trace(err)
	}
	p := &mixedProxy{
		listener: listener,
		socksIn: &muxListener{addr: listener.Addr(), conns: make(chan net.Conn, 16),
			closed: make(chan struct{})},
		httpIn: &muxListener{addr: listener.Addr(), conns: make(chan net.Conn, 16),
			closed: make(chan struct{})},
		conns: make(map[net.Conn]struct{}),
	}
	p.acceptWG.Add(1)
	go p.accept()
	p.socks = newSocksProxy(config, tunneler, p.socksIn)
	p.http = newHttpProxy(config, tunneler, p.httpIn)
	return p, nil
}

func (p *mixedProxy) accept() {
	defer p.acceptWG.Done()
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.conns[conn] = struct{}{}
		p.mu.Unlock()
		go p.classify(conn)
	}
}

func (p *mixedProxy) classify(conn net.Conn) {
	reader := bufio.NewReader(conn)
	first, err := reader.Peek(1)
	if err != nil {
		conn.Close()
		p.remove(conn)
		return
	}
	buffered := &bufferedConn{Conn: conn, reader: reader}
	target := p.httpIn
	if first[0] == 4 || first[0] == 5 {
		target = p.socksIn
	}
	p.remove(conn)
	select {
	case target.conns <- buffered:
	case <-target.closed:
		conn.Close()
	}
}

func (p *mixedProxy) remove(conn net.Conn) {
	p.mu.Lock()
	delete(p.conns, conn)
	p.mu.Unlock()
}

func (p *mixedProxy) Close() {
	p.socks.Close()
	p.http.Close()
	p.listener.Close()
	p.acceptWG.Wait()
	p.mu.Lock()
	for conn := range p.conns {
		conn.Close()
	}
	p.mu.Unlock()
}
