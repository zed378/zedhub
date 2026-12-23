package portmap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

type upnpFakeEntry struct {
	internalClient string
	internalPort   uint16
	enabled        string
	leaseDuration  int64
}

type upnpFakeRouter struct {
	ssdpConn *net.UDPConn
	httpSrv  *httptest.Server
	httpPort uint16

	mu            sync.Mutex
	description   []byte
	descStatus    int
	descHeaders   map[string]string
	descRedirect  string
	descBlock     chan struct{}
	descStarted   chan struct{}
	externalIP    string
	addFault      int
	addRawBody    []byte
	addHook       func() // runs after an entry was added, before the answer
	getExtRawBody []byte
	readbackErr   int
	readbackMod   func(upnpFakeEntry) upnpFakeEntry
	preCheckErr   int

	entries     map[uint16]upnpFakeEntry
	addCalls    []uint16
	deleteCalls []uint16
	seenAdd     map[uint16]bool
	badSOAPHdr  bool

	done chan struct{}
}

func upnpNewFakeRouter(t *testing.T) *upnpFakeRouter {
	t.Helper()
	fr := &upnpFakeRouter{
		externalIP:  "198.51.100.1",
		entries:     make(map[uint16]upnpFakeEntry),
		seenAdd:     make(map[uint16]bool),
		descStatus:  http.StatusOK,
		descHeaders: make(map[string]string),
		done:        make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/desc.xml", fr.handleDesc)
	mux.HandleFunc("/ctl", fr.handleSOAP)
	fr.httpSrv = httptest.NewServer(mux)
	u, err := url.Parse(fr.httpSrv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse server port: %v", err)
	}
	fr.httpPort = uint16(p)
	fr.description = upnpTestDescription("http://127.0.0.1:"+u.Port()+"/ctl", upnpServiceWANIP2)

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		fr.httpSrv.Close()
		t.Fatalf("listen ssdp: %v", err)
	}
	fr.ssdpConn = conn

	go fr.serveSSDP()

	t.Cleanup(func() {
		_ = fr.ssdpConn.Close()
		<-fr.done
		fr.httpSrv.Close()
	})
	return fr
}

func (fr *upnpFakeRouter) searchAddr() netip.AddrPort {
	return fr.ssdpConn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (fr *upnpFakeRouter) newClient() *upnpClient {
	c := NewUPnP(fr.searchAddr()).(*upnpClient)
	c.retryDelay = 40 * time.Millisecond
	c.ssdpTimeout = 500 * time.Millisecond
	c.httpTimeout = 500 * time.Millisecond
	return c
}

func (fr *upnpFakeRouter) serveSSDP() {
	defer close(fr.done)
	buf := make([]byte, 2048)
	for {
		n, from, err := fr.ssdpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if !bytes.HasPrefix(buf[:n], []byte("M-SEARCH * HTTP/1.1\r\n")) {
			continue
		}
		fr.mu.Lock()
		loc := fmt.Sprintf("http://127.0.0.1:%d/desc.xml", fr.httpPort)
		fr.mu.Unlock()
		_, _ = fr.ssdpConn.WriteToUDPAddrPort(ssdpTestPacket("HTTP/1.1 200 OK", loc), from)
	}
}

func (fr *upnpFakeRouter) handleDesc(w http.ResponseWriter, r *http.Request) {
	fr.mu.Lock()
	block := fr.descBlock
	started := fr.descStarted
	redir := fr.descRedirect
	status := fr.descStatus
	body := fr.description
	hdrs := make(map[string]string, len(fr.descHeaders))
	for k, v := range fr.descHeaders {
		hdrs[k] = v
	}
	fr.mu.Unlock()

	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if block != nil {
		select {
		case <-block:
		case <-r.Context().Done():
			return
		}
	}
	for k, v := range hdrs {
		w.Header().Set(k, v)
	}
	if redir != "" {
		http.Redirect(w, r, redir, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=\"utf-8\"")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (fr *upnpFakeRouter) handleSOAP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	rawAction := r.Header.Get("SOAPAction")
	if r.Header.Get("Content-Type") != `text/xml; charset="utf-8"` ||
		!strings.HasPrefix(rawAction, `"`) || !strings.HasSuffix(rawAction, `"`) {
		fr.mu.Lock()
		fr.badSOAPHdr = true
		fr.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	actionHeader := strings.Trim(rawAction, `"`)
	_, action, ok := strings.Cut(actionHeader, "#")
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	switch action {
	case "GetExternalIPAddress":
		fr.mu.Lock()
		raw := fr.getExtRawBody
		ip := fr.externalIP
		fr.mu.Unlock()
		if raw != nil {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}
		soapWriteResponse(w, "GetExternalIPAddressResponse", []soapField{
			{name: "NewExternalIPAddress", value: ip},
		})
	case "GetSpecificPortMappingEntry":
		port := upnpExtractTestPort(body)
		fr.mu.Lock()
		afterAdd := fr.seenAdd[port]
		entry, exists := fr.entries[port]
		rbErr := fr.readbackErr
		rbMod := fr.readbackMod
		preErr := fr.preCheckErr
		fr.mu.Unlock()

		if afterAdd && rbErr != 0 {
			soapWriteFault(w, rbErr)
			return
		}
		if !afterAdd && preErr != 0 {
			soapWriteFault(w, preErr)
			return
		}
		if !exists {
			soapWriteFault(w, soapFaultNoSuchEntry)
			return
		}
		if afterAdd && rbMod != nil {
			entry = rbMod(entry)
		}
		soapWriteResponse(w, "GetSpecificPortMappingEntryResponse", []soapField{
			{name: "NewInternalPort", value: strconv.Itoa(int(entry.internalPort))},
			{name: "NewInternalClient", value: entry.internalClient},
			{name: "NewEnabled", value: entry.enabled},
			{name: "NewPortMappingDescription", value: "zedhub"},
			{name: "NewLeaseDuration", value: strconv.FormatInt(entry.leaseDuration, 10)},
		})
	case "AddPortMapping":
		port := upnpExtractTestPort(body)
		client := upnpExtractTestTag(body, "NewInternalClient")
		inPort := upnpExtractTestTag(body, "NewInternalPort")
		enabled := upnpExtractTestTag(body, "NewEnabled")
		leaseStr := upnpExtractTestTag(body, "NewLeaseDuration")
		ipVal, _ := strconv.Atoi(inPort)
		leaseVal, _ := strconv.ParseInt(leaseStr, 10, 64)

		fr.mu.Lock()
		fr.addCalls = append(fr.addCalls, port)
		raw := fr.addRawBody
		fault := fr.addFault
		existing, exists := fr.entries[port]
		fr.mu.Unlock()

		if raw != nil {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}
		if fault != 0 {
			soapWriteFault(w, fault)
			return
		}
		if exists && (existing.internalClient != client || existing.internalPort != uint16(ipVal)) {
			soapWriteFault(w, soapFaultConflict)
			return
		}

		fr.mu.Lock()
		fr.entries[port] = upnpFakeEntry{
			internalClient: client,
			internalPort:   uint16(ipVal),
			enabled:        enabled,
			leaseDuration:  leaseVal,
		}
		fr.seenAdd[port] = true
		hook := fr.addHook
		fr.mu.Unlock()
		if hook != nil {
			hook()
		}
		soapWriteResponse(w, "AddPortMappingResponse", nil)
	case "DeletePortMapping":
		port := upnpExtractTestPort(body)
		fr.mu.Lock()
		fr.deleteCalls = append(fr.deleteCalls, port)
		_, exists := fr.entries[port]
		if exists {
			delete(fr.entries, port)
		}
		fr.mu.Unlock()
		if !exists {
			soapWriteFault(w, soapFaultNoSuchEntry)
			return
		}
		soapWriteResponse(w, "DeletePortMappingResponse", nil)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func soapWriteResponse(w http.ResponseWriter, action string, fields []soapField) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:`)
	b.WriteString(action)
	b.WriteString(` xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2">`)
	for _, f := range fields {
		b.WriteString("<" + f.name + ">" + f.value + "</" + f.name + ">")
	}
	b.WriteString(`</u:` + action + `></s:Body></s:Envelope>`)
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b.Bytes())
}

func soapWriteFault(w http.ResponseWriter, code int) {
	body := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>err</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, code)
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(body))
}

func upnpExtractTestTag(body []byte, tag string) string {
	open := "<" + tag + ">"
	closeTag := "</" + tag + ">"
	s := string(body)
	i := strings.Index(s, open)
	if i < 0 {
		return ""
	}
	s = s[i+len(open):]
	j := strings.Index(s, closeTag)
	if j < 0 {
		return ""
	}
	return s[:j]
}

func upnpExtractTestPort(body []byte) uint16 {
	v, _ := strconv.Atoi(upnpExtractTestTag(body, "NewExternalPort"))
	return uint16(v)
}

func upnpTestDescription(controlURL, serviceType string) []byte {
	return []byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <URLBase>http://192.0.2.99:9999/</URLBase>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <serviceList>
      <service>
        <serviceType>` + serviceType + `</serviceType>
        <controlURL>` + controlURL + `</controlURL>
      </service>
    </serviceList>
  </device>
</root>`)
}

func upnpTestRequest(port uint16) Request {
	gw := netip.MustParseAddr("127.0.0.1")
	return Request{
		Gateway: gw,
		Source:  gw,
		Port:    port,
	}
}

func TestUPnPParseDescriptionPreferenceAndResolve(t *testing.T) {
	loc, _ := url.Parse("http://127.0.0.1:5000/igd/desc.xml")
	xmlBody := []byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <URLBase>http://192.0.2.1:9999/</URLBase>
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
        <controlURL>/ppp</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>/ip1</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
        <controlURL>ctl/ip2</controlURL>
      </service>
    </serviceList>
  </device>
</root>`)

	svc, err := upnpParseDescription(xmlBody, loc)
	if err != nil {
		t.Fatalf("upnpParseDescription: %v", err)
	}
	if svc.serviceType != upnpServiceWANIP2 {
		t.Fatalf("serviceType = %q, want %q", svc.serviceType, upnpServiceWANIP2)
	}
	if got := svc.controlURL.String(); got != "http://127.0.0.1:5000/igd/ctl/ip2" {
		t.Fatalf("controlURL = %q, want %q", got, "http://127.0.0.1:5000/igd/ctl/ip2")
	}
	if got := svc.String(); got != diag.Redacted {
		t.Fatalf("String() = %q, want %q", got, diag.Redacted)
	}
}

func TestUPnPParseDescriptionRejects(t *testing.T) {
	loc, _ := url.Parse("http://127.0.0.1:5000/desc.xml")

	var deep strings.Builder
	for range 34 {
		deep.WriteString("<a>")
	}
	for range 34 {
		deep.WriteString("</a>")
	}

	var many strings.Builder
	many.WriteString("<root>")
	for range 4097 {
		many.WriteString("<e/>")
	}
	many.WriteString("</root>")

	longCtl := "/" + strings.Repeat("x", ssdpMaxLocationLen)

	cases := []struct {
		name string
		body []byte
	}{
		{name: "empty", body: nil},
		{name: "oversized", body: bytes.Repeat([]byte(" "), upnpMaxDescriptionBytes+1)},
		{name: "dtd doctype", body: []byte(`<!DOCTYPE root [<!ENTITY x "y">]>` + string(upnpTestDescription("/ctl", upnpServiceWANIP1)))},
		{name: "deep nesting", body: []byte(deep.String())},
		{name: "too many elements", body: []byte(many.String())},
		{name: "no matching service", body: upnpTestDescription("/ctl", "urn:schemas-upnp-org:service:Other:1")},
		{name: "control url other host", body: upnpTestDescription("http://127.0.0.2:5000/ctl", upnpServiceWANIP1)},
		{name: "control url other port", body: upnpTestDescription("http://127.0.0.1:5001/ctl", upnpServiceWANIP1)},
		{name: "control url https", body: upnpTestDescription("https://127.0.0.1:5000/ctl", upnpServiceWANIP1)},
		{name: "control url user info", body: upnpTestDescription("http://user@127.0.0.1:5000/ctl", upnpServiceWANIP1)},
		{name: "control url scheme relative other host", body: upnpTestDescription("//evil.example:5000/ctl", upnpServiceWANIP1)},
		{name: "control url too long", body: upnpTestDescription(longCtl, upnpServiceWANIP1)},
		{name: "control url empty", body: upnpTestDescription("", upnpServiceWANIP1)},
		{name: "control url fragment", body: upnpTestDescription("/ctl#frag", upnpServiceWANIP1)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := upnpParseDescription(tc.body, loc); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestUPnPValidateRequest(t *testing.T) {
	c := NewUPnP(netip.AddrPort{})
	if c.Protocol() != ProtocolUPnP {
		t.Fatalf("Protocol() = %v, want %v", c.Protocol(), ProtocolUPnP)
	}
	if got := fmt.Sprint(c); got != diag.Redacted {
		t.Fatalf("Client String() = %q, want %q", got, diag.Redacted)
	}

	bad := []Request{
		{},
		{Gateway: netip.MustParseAddr("::1"), Source: netip.MustParseAddr("127.0.0.1"), Port: 51820},
		{Gateway: netip.MustParseAddr("127.0.0.1"), Source: netip.MustParseAddr("::1"), Port: 51820},
		{Gateway: netip.MustParseAddr("127.0.0.1"), Source: netip.MustParseAddr("127.0.0.1"), Port: 0},
	}
	for i, r := range bad {
		if _, err := c.Map(context.Background(), r); !errors.Is(err, ErrNotOffered) {
			t.Fatalf("case %d Map err = %v, want ErrNotOffered", i, err)
		}
		if err := c.Unmap(context.Background(), r); !errors.Is(err, ErrNotOffered) {
			t.Fatalf("case %d Unmap err = %v, want ErrNotOffered", i, err)
		}
	}
}

func TestUPnPMapGrantRenewDelete(t *testing.T) {
	fr := upnpNewFakeRouter(t)
	c := fr.newClient()
	r := upnpTestRequest(51820)

	m, err := c.Map(context.Background(), r)
	if err != nil {
		t.Fatalf("Map grant: %v", err)
	}
	if m.External != netip.MustParseAddrPort("198.51.100.1:51820") {
		t.Fatalf("External = %v, want 198.51.100.1:51820", m.External)
	}
	if m.Lease != RequestedLease {
		t.Fatalf("Lease = %v, want %v", m.Lease, RequestedLease)
	}

	// Renewal keeps the same external port.
	r.External = m.External
	m2, err := c.Map(context.Background(), r)
	if err != nil {
		t.Fatalf("Map renew: %v", err)
	}
	if m2.External != m.External {
		t.Fatalf("renewed External = %v, want %v", m2.External, m.External)
	}

	// Deletion removes the mapping.
	if err := c.Unmap(context.Background(), r); err != nil {
		t.Fatalf("Unmap: %v", err)
	}
	fr.mu.Lock()
	_, stillThere := fr.entries[51820]
	fr.mu.Unlock()
	if stillThere {
		t.Fatal("mapping still present after Unmap")
	}

	// Deleting again (714) counts as success.
	if err := c.Unmap(context.Background(), r); err != nil {
		t.Fatalf("Unmap 714: %v", err)
	}
	fr.mu.Lock()
	badHdr := fr.badSOAPHdr
	fr.mu.Unlock()
	if badHdr {
		t.Fatal("invalid SOAP Content-Type or SOAPAction header")
	}
}

func TestUPnPUnmapSkipsForeignMappingAndDeletesWhenUnreadable(t *testing.T) {
	fr := upnpNewFakeRouter(t)
	c := fr.newClient()

	fr.mu.Lock()
	fr.entries[51820] = upnpFakeEntry{
		internalClient: "192.0.2.55",
		internalPort:   51820,
		enabled:        "1",
		leaseDuration:  3600,
	}
	fr.mu.Unlock()

	r := upnpTestRequest(51820)
	r.External = netip.MustParseAddrPort("198.51.100.1:51820")

	if err := c.Unmap(context.Background(), r); err != nil {
		t.Fatalf("Unmap foreign: %v", err)
	}
	fr.mu.Lock()
	if len(fr.deleteCalls) != 0 {
		t.Fatalf("DeletePortMapping called %v times on foreign entry", fr.deleteCalls)
	}
	_, stillThere := fr.entries[51820]
	fr.mu.Unlock()
	if !stillThere {
		t.Fatal("foreign mapping was deleted")
	}

	// When entry cannot be read (501), proceed with DeletePortMapping.
	fr.mu.Lock()
	fr.preCheckErr = 501
	fr.entries[51820] = upnpFakeEntry{internalClient: "127.0.0.1", internalPort: 51820, enabled: "1", leaseDuration: 3600}
	fr.mu.Unlock()
	if err := c.Unmap(context.Background(), r); err != nil {
		t.Fatalf("Unmap unreadable: %v", err)
	}
	fr.mu.Lock()
	deleted := len(fr.deleteCalls) == 1
	fr.mu.Unlock()
	if !deleted {
		t.Fatal("expected DeletePortMapping when entry cannot be read")
	}
}

func TestUPnPMapConflictAndForeignPrecheck(t *testing.T) {
	t.Run("foreign entry avoided with random port", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.entries[51820] = upnpFakeEntry{
			internalClient: "192.0.2.77",
			internalPort:   40000,
			enabled:        "1",
			leaseDuration:  3600,
		}
		fr.mu.Unlock()

		c := fr.newClient()
		m, err := c.Map(context.Background(), upnpTestRequest(51820))
		if err != nil {
			t.Fatalf("Map: %v", err)
		}
		p := m.External.Port()
		if p < soapRandPortMin || p > soapRandPortMax {
			t.Fatalf("fallback port %d outside [%d,%d]", p, soapRandPortMin, soapRandPortMax)
		}
		fr.mu.Lock()
		for _, ap := range fr.addCalls {
			if ap == 51820 {
				fr.mu.Unlock()
				t.Fatal("AddPortMapping attempted to overwrite foreign port 51820")
			}
		}
		fr.mu.Unlock()
	})

	t.Run("718 conflict retries up to 3 random ports then refuses", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.addFault = soapFaultConflict
		fr.mu.Unlock()

		c := fr.newClient()
		_, err := c.Map(context.Background(), upnpTestRequest(51820))
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("err = %v, want ErrRefused", err)
		}
		fr.mu.Lock()
		calls := len(fr.addCalls)
		fr.mu.Unlock()
		if calls != 4 {
			t.Fatalf("AddPortMapping called %d times, want 4 (initial + 3 random)", calls)
		}
	})

	t.Run("718 on renewal refuses without retry", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.addFault = soapFaultConflict
		fr.mu.Unlock()

		r := upnpTestRequest(51820)
		r.External = netip.MustParseAddrPort("198.51.100.1:51820")
		c := fr.newClient()
		_, err := c.Map(context.Background(), r)
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("err = %v, want ErrRefused", err)
		}
		fr.mu.Lock()
		calls := len(fr.addCalls)
		fr.mu.Unlock()
		if calls != 1 {
			t.Fatalf("renewal AddPortMapping called %d times, want 1", calls)
		}
	})

	t.Run("725 permanent only refuses", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.addFault = soapFaultPermanentOnly
		fr.mu.Unlock()

		c := fr.newClient()
		_, err := c.Map(context.Background(), upnpTestRequest(51820))
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("err = %v, want ErrRefused", err)
		}
	})
}

func TestUPnPMapReadbackChecksAndDeletes(t *testing.T) {
	cases := []struct {
		name string
		mod  func(upnpFakeEntry) upnpFakeEntry
		err  int
	}{
		{
			name: "lease zero",
			mod:  func(e upnpFakeEntry) upnpFakeEntry { e.leaseDuration = 0; return e },
		},
		{
			name: "lease too short",
			mod:  func(e upnpFakeEntry) upnpFakeEntry { e.leaseDuration = 60; return e },
		},
		{
			name: "other client",
			mod:  func(e upnpFakeEntry) upnpFakeEntry { e.internalClient = "192.0.2.88"; return e },
		},
		{
			name: "other port",
			mod:  func(e upnpFakeEntry) upnpFakeEntry { e.internalPort = 51821; return e },
		},
		{
			name: "disabled",
			mod:  func(e upnpFakeEntry) upnpFakeEntry { e.enabled = "0"; return e },
		},
		{
			name: "unreadable entry",
			err:  501,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fr := upnpNewFakeRouter(t)
			fr.mu.Lock()
			fr.readbackMod = tc.mod
			fr.readbackErr = tc.err
			fr.mu.Unlock()

			c := fr.newClient()
			_, err := c.Map(context.Background(), upnpTestRequest(51820))
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("err = %v, want ErrRefused", err)
			}
			fr.mu.Lock()
			dels := len(fr.deleteCalls)
			fr.mu.Unlock()
			if dels != 1 {
				t.Fatalf("expected 1 best-effort DeletePortMapping, got %d", dels)
			}
		})
	}
}

// The router did not say who owned the port before, so the entry of another
// client is not ours to delete.
func TestUPnPMapNeverDeletesAForeignEntry(t *testing.T) {
	fr := upnpNewFakeRouter(t)
	fr.mu.Lock()
	fr.preCheckErr = 501
	fr.readbackMod = func(e upnpFakeEntry) upnpFakeEntry { e.internalClient = "192.0.2.88"; return e }
	fr.mu.Unlock()
	if _, err := fr.newClient().Map(t.Context(), upnpTestRequest(51820)); !errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(fr.deleteCalls) != 0 {
		t.Fatal("deleted the mapping of another client")
	}
}

func TestUPnPMapUndoesAnAddThatWasCanceled(t *testing.T) {
	fr := upnpNewFakeRouter(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fr.mu.Lock()
	fr.addHook = cancel
	fr.mu.Unlock()
	if _, err := fr.newClient().Map(ctx, upnpTestRequest(51820)); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(fr.entries) != 0 || len(fr.deleteCalls) != 1 {
		t.Fatal("the mapping stays in the router")
	}
}

func TestUPnPMapErrorsAndLimits(t *testing.T) {
	t.Run("redirect refused", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.descRedirect = fmt.Sprintf("http://127.0.0.1:%d/other", fr.httpPort)
		fr.mu.Unlock()
		if _, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820)); !errors.Is(err, ErrNotOffered) {
			t.Fatalf("err = %v, want ErrNotOffered", err)
		}
	})

	t.Run("oversized description body", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.description = bytes.Repeat([]byte("a"), upnpMaxDescriptionBytes+1)
		fr.mu.Unlock()
		if _, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820)); !errors.Is(err, ErrNotOffered) {
			t.Fatalf("err = %v, want ErrNotOffered", err)
		}
	})

	t.Run("oversized description headers", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.descHeaders["X-Big"] = strings.Repeat("h", upnpMaxHeaderBytes+100)
		fr.mu.Unlock()
		if _, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820)); !errors.Is(err, ErrNotOffered) {
			t.Fatalf("err = %v, want ErrNotOffered", err)
		}
	})

	t.Run("oversized soap body", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.getExtRawBody = bytes.Repeat([]byte("s"), soapMaxBodyBytes+1)
		fr.mu.Unlock()
		if _, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820)); !errors.Is(err, ErrNotOffered) {
			t.Fatalf("err = %v, want ErrNotOffered", err)
		}
	})

	t.Run("parse error on AddPortMapping returns ErrRefused", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.addRawBody = []byte("<not-valid-xml")
		fr.mu.Unlock()
		if _, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820)); !errors.Is(err, ErrRefused) {
			t.Fatalf("err = %v, want ErrRefused", err)
		}
	})

	t.Run("slow server is bounded", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		block := make(chan struct{})
		defer close(block)
		fr.mu.Lock()
		fr.descBlock = block
		fr.mu.Unlock()

		c := fr.newClient()
		c.httpTimeout = 120 * time.Millisecond
		start := time.Now()
		_, err := c.Map(context.Background(), upnpTestRequest(51820))
		elapsed := time.Since(start)
		if !errors.Is(err, ErrNotOffered) {
			t.Fatalf("err = %v, want ErrNotOffered", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("slow server took %v, expected bounded timeout", elapsed)
		}
	})

	t.Run("context cancel during http returns context error", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		block := make(chan struct{})
		started := make(chan struct{}, 1)
		defer close(block)
		fr.mu.Lock()
		fr.descBlock = block
		fr.descStarted = started
		fr.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := fr.newClient().Map(ctx, upnpTestRequest(51820))
			done <- err
		}()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("description handler never started")
		}
		cancel()
		err := <-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("error text holds no address or port", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.addFault = soapFaultConflict
		fr.mu.Unlock()
		_, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820))
		if err == nil {
			t.Fatal("expected error")
		}
		msg := err.Error()
		for _, secret := range []string{"127.0.0.1", "198.51.100.1", "51820", strconv.Itoa(int(fr.httpPort))} {
			if strings.Contains(msg, secret) {
				t.Fatalf("error %q leaked %q", msg, secret)
			}
		}
	})

	t.Run("non-ipv4 external address returns ErrNotOffered", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.externalIP = "2001:db8::1"
		fr.mu.Unlock()
		if _, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820)); !errors.Is(err, ErrNotOffered) {
			t.Fatalf("err = %v, want ErrNotOffered", err)
		}
	})

	t.Run("readback lease above requested is clamped", func(t *testing.T) {
		fr := upnpNewFakeRouter(t)
		fr.mu.Lock()
		fr.readbackMod = func(e upnpFakeEntry) upnpFakeEntry { e.leaseDuration = 7200; return e }
		fr.mu.Unlock()
		m, err := fr.newClient().Map(context.Background(), upnpTestRequest(51820))
		if err != nil {
			t.Fatalf("Map: %v", err)
		}
		if m.Lease != RequestedLease {
			t.Fatalf("Lease = %v, want %v", m.Lease, RequestedLease)
		}
	})
}

func FuzzParseDescription(f *testing.F) {
	loc, _ := url.Parse("http://127.0.0.1:5000/desc.xml")
	f.Add(upnpTestDescription("/ctl", upnpServiceWANIP2))
	f.Add(upnpTestDescription("http://127.0.0.1:5000/ctl", upnpServiceWANIP1))
	f.Add(upnpTestDescription("ctl", upnpServiceWANPPP1))
	f.Add(upnpTestDescription("http://evil.example/ctl", upnpServiceWANIP1))
	f.Add([]byte(`<!DOCTYPE root>`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		svc, err := upnpParseDescription(data, loc)
		if err != nil {
			return
		}
		if len(data) > upnpMaxDescriptionBytes {
			t.Fatalf("accepted description of length %d", len(data))
		}
		switch svc.serviceType {
		case upnpServiceWANIP2, upnpServiceWANIP1, upnpServiceWANPPP1:
		default:
			t.Fatalf("unexpected service type %q", svc.serviceType)
		}
		s := svc.controlURL.String()
		if len(s) == 0 || len(s) > ssdpMaxLocationLen {
			t.Fatalf("invalid controlURL len %d", len(s))
		}
		if svc.controlURL.Scheme != "http" || svc.controlURL.User != nil || strings.Contains(s, "#") {
			t.Fatalf("invalid controlURL %q", s)
		}
		lh, lp, _ := ssdpLocationHostPort(loc)
		ch, cp, cerr := ssdpLocationHostPort(svc.controlURL)
		if cerr != nil || ch != lh || cp != lp {
			t.Fatalf("controlURL host/port mismatch")
		}
		if fmt.Sprint(svc) != diag.Redacted {
			t.Fatal("upnpService must format as redacted")
		}
	})
}
