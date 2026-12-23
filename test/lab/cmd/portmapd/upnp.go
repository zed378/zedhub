package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	igdDeviceType    = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	wanIPConnService = "urn:schemas-upnp-org:service:WANIPConnection:1"
	upnpControlPath  = "/ctl/IPConn"
	upnpDescPath     = "/rootDesc.xml"
	upnpUDN          = "uuid:00000000-0000-4000-8000-7a6564687562"

	upnpErrInvalidAction = 401
	upnpErrInvalidArgs   = 402
	upnpErrActionFailed  = 501
	upnpErrNotAuthorized = 606
	upnpErrNoSuchEntry   = 714
	upnpErrConflict      = 718

	maxXMLDepth    = 32
	maxXMLElements = 256
)

const rootDescXML = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>zedhub-lab-router</friendlyName>
    <manufacturer>zedhub</manufacturer>
    <modelName>portmapd</modelName>
    <UDN>` + upnpUDN + `</UDN>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <friendlyName>WANDevice</friendlyName>
        <manufacturer>zedhub</manufacturer>
        <modelName>portmapd</modelName>
        <UDN>uuid:00000000-0000-4000-8000-7a6564687563</UDN>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <friendlyName>WANConnectionDevice</friendlyName>
            <manufacturer>zedhub</manufacturer>
            <modelName>portmapd</modelName>
            <UDN>uuid:00000000-0000-4000-8000-7a6564687564</UDN>
            <serviceList>
              <service>
                <serviceType>` + wanIPConnService + `</serviceType>
                <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
                <controlURL>` + upnpControlPath + `</controlURL>
                <eventSubURL>/evt/IPConn</eventSubURL>
                <SCPDURL>/scpd/IPConn.xml</SCPDURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>
`

func (s *server) serveSSDP(ctx context.Context) {
	buf := make([]byte, maxDatagram+1)
	for {
		n, from, err := s.ssdpRecv.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n > maxDatagram {
			continue
		}
		if resp, ok := handleSSDP(buf[:n], s.location); ok {
			_, _ = s.ssdpSend.WriteToUDPAddrPort(resp, from)
		}
	}
}

func handleSSDP(req []byte, location string) ([]byte, bool) {
	if len(req) == 0 || len(req) > maxDatagram {
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(string(req), "\r\n", "\n"), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "M-SEARCH * HTTP/1.") {
		return nil, false
	}
	var man, st string
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "MAN":
			man = strings.TrimSpace(v)
		case "ST":
			st = strings.TrimSpace(v)
		}
	}
	if !strings.EqualFold(man, `"ssdp:discover"`) {
		return nil, false
	}
	if st != igdDeviceType && st != "ssdp:all" {
		return nil, false
	}
	resp := "HTTP/1.1 200 OK\r\n" +
		"CACHE-CONTROL: max-age=1800\r\n" +
		"EXT:\r\n" +
		"LOCATION: " + location + "\r\n" +
		"SERVER: Linux/1.0 UPnP/1.0 zedhub-portmapd/1.0\r\n" +
		"ST: " + igdDeviceType + "\r\n" +
		"USN: " + upnpUDN + "::" + igdDeviceType + "\r\n" +
		"\r\n"
	return []byte(resp), true
}

func (s *server) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(upnpDescPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		_, _ = io.WriteString(w, rootDescXML)
	})
	mux.HandleFunc(upnpControlPath, s.handleSOAP)
	return mux
}

func (s *server) handleSOAP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHTTPBody))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	headerAction := parseSOAPAction(r.Header.Get("SOAPACTION"))
	if headerAction == "" {
		writeSOAPFault(w, upnpErrInvalidAction, "Invalid Action")
		return
	}
	bodyAction, args, err := parseSOAPBody(body)
	if err != nil || bodyAction != headerAction {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !remote.Addr().Unmap().Is4() {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	senderIP := remote.Addr().Unmap()

	switch headerAction {
	case "GetExternalIPAddress":
		writeSOAPResponse(w, headerAction, "<NewExternalIPAddress>"+s.cfg.external.String()+"</NewExternalIPAddress>")
	case "AddPortMapping":
		s.handleAddPortMapping(w, senderIP, args)
	case "GetSpecificPortMappingEntry":
		s.handleGetPortMapping(w, args)
	case "DeletePortMapping":
		s.handleDeletePortMapping(w, senderIP, args)
	default:
		writeSOAPFault(w, upnpErrInvalidAction, "Invalid Action")
	}
}

func (s *server) handleAddPortMapping(w http.ResponseWriter, senderIP netip.Addr, args map[string]string) {
	if args["NewRemoteHost"] != "" || args["NewProtocol"] != "UDP" {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	extPort, ok := parsePort(args["NewExternalPort"])
	if !ok {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	intPort, ok := parsePort(args["NewInternalPort"])
	if !ok {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	if args["NewEnabled"] != "1" {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	reqLease, err := strconv.ParseUint(args["NewLeaseDuration"], 10, 32)
	if err != nil {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	clientIP, err := netip.ParseAddr(args["NewInternalClient"])
	if err != nil || !clientIP.Is4() {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	if clientIP != senderIP {
		s.recordDeny()
		writeSOAPFault(w, upnpErrNotAuthorized, "Action not authorized")
		return
	}
	lease := uint32(reqLease) // #nosec G115 -- ParseUint bitSize 32
	if lease == 0 || lease > s.cfg.lease {
		lease = s.cfg.lease
	}
	status := s.store.upsertExternal(extPort, clientIP, intPort, lease, s.now())
	switch status {
	case upsertConflict:
		s.recordDeny()
		writeSOAPFault(w, upnpErrConflict, "ConflictInMappingEntry")
		return
	case upsertFull:
		s.recordDeny()
		writeSOAPFault(w, upnpErrActionFailed, "Action Failed")
		return
	case upsertAdded:
		s.recordChange("add", mapping{extPort: extPort, internalIP: clientIP, internalPort: intPort, lease: lease})
	case upsertRenewed:
		s.recordChange("renew", mapping{extPort: extPort, internalIP: clientIP, internalPort: intPort, lease: lease})
	}
	writeSOAPResponse(w, "AddPortMapping", "")
}

func (s *server) handleGetPortMapping(w http.ResponseWriter, args map[string]string) {
	if args["NewRemoteHost"] != "" || args["NewProtocol"] != "UDP" {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	extPort, ok := parsePort(args["NewExternalPort"])
	if !ok {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	m, found := s.store.findByExtPort(extPort)
	if !found {
		writeSOAPFault(w, upnpErrNoSuchEntry, "NoSuchEntryInArray")
		return
	}
	rem := remainingSeconds(m.expiresAt, s.now())
	inner := fmt.Sprintf(
		"<NewInternalPort>%d</NewInternalPort>"+
			"<NewInternalClient>%s</NewInternalClient>"+
			"<NewEnabled>1</NewEnabled>"+
			"<NewPortMappingDescription>zedhub</NewPortMappingDescription>"+
			"<NewLeaseDuration>%d</NewLeaseDuration>",
		m.internalPort, m.internalIP, rem,
	)
	writeSOAPResponse(w, "GetSpecificPortMappingEntry", inner)
}

func (s *server) handleDeletePortMapping(w http.ResponseWriter, senderIP netip.Addr, args map[string]string) {
	if args["NewRemoteHost"] != "" || args["NewProtocol"] != "UDP" {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	extPort, ok := parsePort(args["NewExternalPort"])
	if !ok {
		writeSOAPFault(w, upnpErrInvalidArgs, "Invalid Args")
		return
	}
	deleted, errCode := s.store.deleteExternal(extPort, senderIP)
	switch errCode {
	case upnpErrNoSuchEntry:
		writeSOAPFault(w, upnpErrNoSuchEntry, "NoSuchEntryInArray")
		return
	case upnpErrNotAuthorized:
		s.recordDeny()
		writeSOAPFault(w, upnpErrNotAuthorized, "Action not authorized")
		return
	}
	s.recordChange("delete", deleted)
	writeSOAPResponse(w, "DeletePortMapping", "")
}

func parseSOAPAction(raw string) string {
	s := strings.Trim(strings.TrimSpace(raw), `"`)
	svc, act, ok := strings.Cut(s, "#")
	if !ok || svc != wanIPConnService || act == "" {
		return ""
	}
	return act
}

func parseSOAPBody(body []byte) (string, map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	var (
		depth    int
		elements int
		inBody   bool
		action   string
		argName  string
		argText  strings.Builder
		args     = make(map[string]string)
	)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", nil, errFailed
		}
		switch t := tok.(type) {
		case xml.Directive:
			// Reject DTD/entity declarations (AB-04).
			return "", nil, errFailed
		case xml.StartElement:
			depth++
			elements++
			if depth > maxXMLDepth || elements > maxXMLElements {
				return "", nil, errFailed
			}
			switch {
			case depth == 2 && t.Name.Local == "Body":
				inBody = true
			case inBody && depth == 3 && action == "":
				action = t.Name.Local
			case inBody && depth == 4 && action != "":
				argName = t.Name.Local
				argText.Reset()
			}
		case xml.CharData:
			if argName != "" {
				argText.Write(t)
			}
		case xml.EndElement:
			if argName != "" && depth == 4 {
				args[argName] = strings.TrimSpace(argText.String())
				argName = ""
			}
			if inBody && depth == 2 {
				inBody = false
			}
			depth--
		}
	}
	if action == "" {
		return "", nil, errFailed
	}
	return action, args, nil
}

func parsePort(s string) (uint16, bool) {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint16(v), true // #nosec G115 -- ParseUint bitSize 16
}

func remainingSeconds(expiresAt, now time.Time) uint32 {
	d := expiresAt.Sub(now)
	if d <= 0 {
		return 0
	}
	secs := int64((d + time.Second - 1) / time.Second)
	if secs > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(secs) // #nosec G115 -- range checked above
}

func writeSOAPResponse(w http.ResponseWriter, action, inner string) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	// #nosec G705 -- inner holds only parsed numbers and addresses, and no browser reads it
	_, _ = fmt.Fprintf(w,
		`<?xml version="1.0"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`+
			`<s:Body><u:%sResponse xmlns:u="%s">%s</u:%sResponse></s:Body></s:Envelope>`,
		action, wanIPConnService, inner, action,
	)
}

func writeSOAPFault(w http.ResponseWriter, code int, desc string) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = fmt.Fprintf(w,
		`<?xml version="1.0"?>`+
			`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`+
			`<s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>`+
			`<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">`+
			`<errorCode>%d</errorCode><errorDescription>%s</errorDescription>`+
			`</UPnPError></detail></s:Fault></s:Body></s:Envelope>`,
		code, desc,
	)
}
