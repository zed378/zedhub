package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHandleSSDP(t *testing.T) {
	loc := "http://127.0.0.1:5000/rootDesc.xml"
	for _, st := range []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"ssdp:all",
	} {
		req := fmt.Sprintf("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", st)
		resp, ok := handleSSDP([]byte(req), loc)
		if !ok {
			t.Fatalf("expected reply for ST=%s", st)
		}
		s := string(resp)
		if !strings.HasPrefix(s, "HTTP/1.1 200 OK\r\n") || !strings.Contains(s, "LOCATION: "+loc+"\r\n") || !strings.Contains(s, "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n") {
			t.Fatalf("unexpected SSDP response:\n%s", s)
		}
	}

	for name, req := range map[string][]byte{
		"wrong st":   []byte("M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n"),
		"no man":     []byte("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n"),
		"not search": []byte("NOTIFY * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n"),
		"oversized":  make([]byte, maxDatagram+1),
	} {
		if _, ok := handleSSDP(req, loc); ok {
			t.Fatalf("expected no reply for %s", name)
		}
	}
}

func soapCall(t *testing.T, url, action, innerXML string) (int, string) {
	t.Helper()
	body := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`, action, wanIPConnService, innerXML, action)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPACTION", fmt.Sprintf(`"%s#%s"`, wanIPConnService, action))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return resp.StatusCode, string(data)
}

func assertFault(t *testing.T, status int, body, wantCode string) {
	t.Helper()
	if status != http.StatusInternalServerError {
		t.Fatalf("status=%d want 500 body=%s", status, body)
	}
	want := "<errorCode>" + wantCode + "</errorCode>"
	if !strings.Contains(body, want) {
		t.Fatalf("expected fault %s, got:\n%s", wantCode, body)
	}
}

func TestUPnPDescriptionActionsAndFaults(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	cfg := testConfig("upnp", ev)
	srv, err := startServer(ctx, cfg, testOptions(clock))
	if err != nil {
		t.Fatalf("startServer: %v", err)
	}
	defer func() {
		cancel()
		if err := srv.wait(); err != nil {
			t.Errorf("wait: %v", err)
		}
	}()
	if srv.udpAddr().IsValid() {
		t.Fatalf("upnp mode must not bind port 5351")
	}

	base := "http://" + srv.httpAddr().String()
	// 1. Device description contains nested IGD -> WANDevice -> WANConnectionDevice -> WANIPConnection:1.
	resp, err := http.Get(base + "/rootDesc.xml")
	if err != nil {
		t.Fatalf("GET rootDesc.xml: %v", err)
	}
	desc, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rootDesc status=%d", resp.StatusCode)
	}
	if err := xml.Unmarshal(desc, new(any)); err != nil {
		t.Fatalf("invalid rootDesc XML: %v", err)
	}
	for _, want := range []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:WANDevice:1",
		"urn:schemas-upnp-org:device:WANConnectionDevice:1",
		"urn:schemas-upnp-org:service:WANIPConnection:1",
		"<controlURL>/ctl/IPConn</controlURL>",
	} {
		if !strings.Contains(string(desc), want) {
			t.Fatalf("rootDesc missing %q", want)
		}
	}

	ctl := base + "/ctl/IPConn"
	// 2. GetExternalIPAddress.
	status, body := soapCall(t, ctl, "GetExternalIPAddress", "")
	if status != http.StatusOK || !strings.Contains(body, "<NewExternalIPAddress>198.18.0.10</NewExternalIPAddress>") {
		t.Fatalf("GetExternalIPAddress status=%d body=%s", status, body)
	}

	// 3. GetSpecificPortMappingEntry missing -> fault 714.
	status, body = soapCall(t, ctl, "GetSpecificPortMappingEntry", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol>")
	assertFault(t, status, body, "714")

	// 4. AddPortMapping with wrong internal client -> fault 606.
	status, body = soapCall(t, ctl, "AddPortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>127.0.0.2</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>t</NewPortMappingDescription><NewLeaseDuration>1000</NewLeaseDuration>")
	assertFault(t, status, body, "606")

	// 5. AddPortMapping with invalid args -> fault 402.
	for name, args := range map[string]string{
		"tcp":         "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewLeaseDuration>1000</NewLeaseDuration>",
		"remote host": "<NewRemoteHost>1.2.3.4</NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewLeaseDuration>1000</NewLeaseDuration>",
		"disabled":    "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>0</NewEnabled><NewLeaseDuration>1000</NewLeaseDuration>",
		"zero port":   "<NewRemoteHost></NewRemoteHost><NewExternalPort>0</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewLeaseDuration>1000</NewLeaseDuration>",
	} {
		t.Run("invalid_"+name, func(t *testing.T) {
			st, b := soapCall(t, ctl, "AddPortMapping", args)
			assertFault(t, st, b, "402")
		})
	}

	// 6. AddPortMapping succeeds with requested external port 47100.
	status, body = soapCall(t, ctl, "AddPortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>t</NewPortMappingDescription><NewLeaseDuration>1000</NewLeaseDuration>")
	if status != http.StatusOK || !strings.Contains(body, "AddPortMappingResponse") {
		t.Fatalf("AddPortMapping status=%d body=%s", status, body)
	}

	// 7. Renew same entry.
	clock.advance(200 * time.Second)
	status, body = soapCall(t, ctl, "AddPortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>t</NewPortMappingDescription><NewLeaseDuration>500</NewLeaseDuration>")
	if status != http.StatusOK {
		t.Fatalf("renew status=%d body=%s", status, body)
	}

	// 8. Conflict on same external port with different internal port -> fault 718.
	status, body = soapCall(t, ctl, "AddPortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51821</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>t</NewPortMappingDescription><NewLeaseDuration>500</NewLeaseDuration>")
	assertFault(t, status, body, "718")

	// 9. GetSpecificPortMappingEntry returns remaining lease.
	clock.advance(125 * time.Second)
	status, body = soapCall(t, ctl, "GetSpecificPortMappingEntry", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol>")
	if status != http.StatusOK || !strings.Contains(body, "<NewLeaseDuration>375</NewLeaseDuration>") || !strings.Contains(body, "<NewInternalPort>51820</NewInternalPort>") {
		t.Fatalf("GetSpecificPortMappingEntry status=%d body=%s", status, body)
	}

	// After expiry, entry is NOT actively removed and reports remaining lease 0.
	clock.advance(400 * time.Second)
	status, body = soapCall(t, ctl, "GetSpecificPortMappingEntry", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol>")
	if status != http.StatusOK || !strings.Contains(body, "<NewLeaseDuration>0</NewLeaseDuration>") {
		t.Fatalf("expired GetSpecificPortMappingEntry status=%d body=%s", status, body)
	}

	// 10. DeletePortMapping succeeds; second delete returns 714.
	status, body = soapCall(t, ctl, "DeletePortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol>")
	if status != http.StatusOK || !strings.Contains(body, "DeletePortMappingResponse") {
		t.Fatalf("DeletePortMapping status=%d body=%s", status, body)
	}
	status, body = soapCall(t, ctl, "DeletePortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47100</NewExternalPort><NewProtocol>UDP</NewProtocol>")
	assertFault(t, status, body, "714")

	// 11. Oversized HTTP body (>16 KiB) rejected.
	bigReq, _ := http.NewRequest(http.MethodPost, ctl, bytes.NewReader(make([]byte, maxHTTPBody+1)))
	bigReq.Header.Set("SOAPACTION", fmt.Sprintf(`"%s#GetExternalIPAddress"`, wanIPConnService))
	bigResp, err := http.DefaultClient.Do(bigReq)
	if err != nil {
		t.Fatalf("big request: %v", err)
	}
	_ = bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("big body status=%d want 413", bigResp.StatusCode)
	}

	// 12. DTD rejected with fault 402.
	dtdReq, _ := http.NewRequest(http.MethodPost, ctl, strings.NewReader(`<!DOCTYPE x><s:Envelope/>`))
	dtdReq.Header.Set("SOAPACTION", fmt.Sprintf(`"%s#GetExternalIPAddress"`, wanIPConnService))
	dtdResp, err := http.DefaultClient.Do(dtdReq)
	if err != nil {
		t.Fatalf("dtd request: %v", err)
	}
	dtdBody, _ := io.ReadAll(dtdResp.Body)
	_ = dtdResp.Body.Close()
	assertFault(t, dtdResp.StatusCode, string(dtdBody), "402")

	// 13. Fill table to 16 entries; 17th fails.
	for i := range uint16(maxMappings) {
		args := fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewLeaseDuration>100</NewLeaseDuration>", 48000+i, 52000+i)
		st, b := soapCall(t, ctl, "AddPortMapping", args)
		if st != http.StatusOK {
			t.Fatalf("entry %d status=%d body=%s", i, st, b)
		}
	}
	args17 := "<NewRemoteHost></NewRemoteHost><NewExternalPort>48100</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>52100</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewLeaseDuration>100</NewLeaseDuration>"
	status, body = soapCall(t, ctl, "AddPortMapping", args17)
	assertFault(t, status, body, "501")

	lines := readEvents(t, ev)
	wantPrefix := []string{
		"ready upnp",
		"deny",
		"add 47100 127.0.0.1 51820 1000",
		"renew 47100 127.0.0.1 51820 500",
		"deny",
		"delete 47100 127.0.0.1 51820",
	}
	assertLines(t, lines[:len(wantPrefix)], wantPrefix)
	if lines[len(lines)-1] != "deny" {
		t.Fatalf("expected trailing deny for full table, got %q", lines[len(lines)-1])
	}
}

func TestUPnPDeleteWrongOwner(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	clock := newFakeClock()
	el, err := openEventLog(ev)
	if err != nil {
		t.Fatalf("openEventLog: %v", err)
	}
	defer func() { _ = el.close() }()
	s := &server{
		cfg: config{
			mode:     "upnp",
			listen:   netip.MustParseAddr("10.0.0.1"),
			external: netip.MustParseAddr("198.18.0.1"),
			lease:    3600,
		},
		now:    clock.Now,
		start:  clock.Now(),
		events: el,
	}
	h := s.httpHandler()

	send := func(remote, action, inner string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`, action, wanIPConnService, inner, action)
		req := httptest.NewRequest(http.MethodPost, "/ctl/IPConn", strings.NewReader(body))
		req.RemoteAddr = remote
		req.Header.Set("SOAPACTION", fmt.Sprintf(`"%s#%s"`, wanIPConnService, action))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	if rr := send("10.0.0.2:40000", "AddPortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47200</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>51820</NewInternalPort><NewInternalClient>10.0.0.2</NewInternalClient><NewEnabled>1</NewEnabled><NewLeaseDuration>100</NewLeaseDuration>"); rr.Code != http.StatusOK {
		t.Fatalf("add code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr := send("10.0.0.3:40000", "DeletePortMapping", "<NewRemoteHost></NewRemoteHost><NewExternalPort>47200</NewExternalPort><NewProtocol>UDP</NewProtocol>")
	assertFault(t, rr.Code, rr.Body.String(), "606")
}
