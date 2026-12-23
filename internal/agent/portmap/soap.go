package portmap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

const (
	soapMaxBodyBytes       = 16384
	soapFaultNoSuchEntry   = 714
	soapFaultConflict      = 718
	soapFaultPermanentOnly = 725
	soapMaxFaultCode       = 99999
	soapMaxConflictRetries = 3
	soapRandPortMin        = 20000
	soapRandPortMax        = 59999
)

var (
	errSOAPInvalid   = errors.New("portmap: invalid soap answer")
	errSOAPTransport = errors.New("portmap: soap transport error")
	soapRandSpan     = big.NewInt(soapRandPortMax - soapRandPortMin + 1)
)

type soapFaultError struct {
	code int
}

func (e *soapFaultError) Error() string {
	return fmt.Sprintf("portmap: soap fault %d", e.code)
}

type soapField struct {
	name  string
	value string
}

type soapAnswer struct {
	action         string
	isFault        bool
	faultCode      int
	externalIP     string
	internalClient string
	internalPort   string
	enabled        string
	leaseDuration  string
}

func (soapAnswer) String() string             { return diag.Redacted }
func (soapAnswer) GoString() string           { return diag.Redacted }
func (soapAnswer) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (soapAnswer) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

func soapBuildRequest(serviceType, action string, fields []soapField) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	b.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">`)
	b.WriteString(`<s:Body><u:`)
	b.WriteString(action)
	b.WriteString(` xmlns:u="`)
	if err := xml.EscapeText(&b, []byte(serviceType)); err != nil {
		return nil, err
	}
	b.WriteString(`">`)
	for _, f := range fields {
		b.WriteByte('<')
		b.WriteString(f.name)
		b.WriteByte('>')
		if err := xml.EscapeText(&b, []byte(f.value)); err != nil {
			return nil, err
		}
		b.WriteString("</")
		b.WriteString(f.name)
		b.WriteByte('>')
	}
	b.WriteString(`</u:`)
	b.WriteString(action)
	b.WriteString(`></s:Body></s:Envelope>`)
	return b.Bytes(), nil
}

// soapParseAnswer parses a SOAP response or UPnP fault under strict XML limits (AB-04).
func soapParseAnswer(data []byte) (soapAnswer, error) {
	if len(data) == 0 || len(data) > soapMaxBodyBytes {
		return soapAnswer{}, errSOAPInvalid
	}
	dec := upnpNewXMLDecoder(data)

	depth := 0
	elements := 0
	seenEnvelope := false
	seenBody := false
	seenAction := false
	inEnvelope := false
	inBody := false
	inFault := false
	inDetail := false
	inUPnPError := false
	inErrorCode := false
	fieldName := ""

	var ans soapAnswer
	var buf strings.Builder

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return soapAnswer{}, errSOAPInvalid
		}
		switch t := tok.(type) {
		case xml.Directive:
			return soapAnswer{}, errSOAPInvalid
		case xml.StartElement:
			depth++
			if depth > upnpMaxXMLDepth {
				return soapAnswer{}, errSOAPInvalid
			}
			elements++
			if elements > upnpMaxXMLElements {
				return soapAnswer{}, errSOAPInvalid
			}
			if inErrorCode || fieldName != "" {
				return soapAnswer{}, errSOAPInvalid
			}

			switch depth {
			case 1:
				if t.Name.Local != "Envelope" || seenEnvelope {
					return soapAnswer{}, errSOAPInvalid
				}
				seenEnvelope = true
				inEnvelope = true
			case 2:
				if inEnvelope && t.Name.Local == "Body" {
					if seenBody {
						return soapAnswer{}, errSOAPInvalid
					}
					seenBody = true
					inBody = true
				}
			case 3:
				if !inBody {
					continue
				}
				if seenAction {
					return soapAnswer{}, errSOAPInvalid
				}
				seenAction = true
				if t.Name.Local == "Fault" {
					inFault = true
					ans.isFault = true
				} else {
					ans.action = t.Name.Local
				}
			case 4:
				if inFault && t.Name.Local == "detail" {
					inDetail = true
				} else if inBody && !inFault {
					switch t.Name.Local {
					case "NewExternalIPAddress", "NewInternalClient", "NewInternalPort", "NewEnabled", "NewLeaseDuration":
						fieldName = t.Name.Local
						buf.Reset()
					}
				}
			case 5:
				if inDetail && t.Name.Local == "UPnPError" {
					inUPnPError = true
				}
			case 6:
				if inUPnPError && t.Name.Local == "errorCode" {
					inErrorCode = true
					buf.Reset()
				}
			}
		case xml.EndElement:
			switch depth {
			case 6:
				if inErrorCode {
					code, cerr := strconv.ParseUint(strings.TrimSpace(buf.String()), 10, 32)
					if cerr != nil || code > soapMaxFaultCode {
						return soapAnswer{}, errSOAPInvalid
					}
					ans.faultCode = int(code) // #nosec G115 -- bounded by soapMaxFaultCode.
					inErrorCode = false
				}
			case 5:
				inUPnPError = false
			case 4:
				if fieldName != "" {
					val := buf.String()
					switch fieldName {
					case "NewExternalIPAddress":
						ans.externalIP = val
					case "NewInternalClient":
						ans.internalClient = val
					case "NewInternalPort":
						ans.internalPort = val
					case "NewEnabled":
						ans.enabled = val
					case "NewLeaseDuration":
						ans.leaseDuration = val
					}
					fieldName = ""
				}
				inDetail = false
			case 3:
				inFault = false
			case 2:
				inBody = false
			case 1:
				inEnvelope = false
			}
			depth--
			if depth < 0 {
				return soapAnswer{}, errSOAPInvalid
			}
		case xml.CharData:
			if inErrorCode || fieldName != "" {
				buf.Write(t)
			}
		}
	}

	if depth != 0 || !seenEnvelope || !seenBody || !seenAction {
		return soapAnswer{}, errSOAPInvalid
	}
	if ans.isFault {
		if ans.faultCode == 0 {
			return soapAnswer{}, errSOAPInvalid
		}
		ans.action = ""
	} else if ans.action == "" {
		return soapAnswer{}, errSOAPInvalid
	}
	return ans, nil
}

func soapCall(ctx context.Context, client *http.Client, svc upnpService, action string, fields []soapField, timeout time.Duration) (soapAnswer, error) {
	body, err := soapBuildRequest(svc.serviceType, action, fields)
	if err != nil {
		return soapAnswer{}, errSOAPInvalid
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodPost, svc.controlURL.String(), bytes.NewReader(body))
	if err != nil {
		return soapAnswer{}, errSOAPTransport
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+svc.serviceType+`#`+action+`"`)

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return soapAnswer{}, ctx.Err()
		}
		return soapAnswer{}, errSOAPTransport
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusInternalServerError {
		return soapAnswer{}, errSOAPTransport
	}
	raw, err := upnpReadLimited(resp.Body, soapMaxBodyBytes)
	if err != nil {
		if ctx.Err() != nil {
			return soapAnswer{}, ctx.Err()
		}
		return soapAnswer{}, errSOAPTransport
	}
	ans, err := soapParseAnswer(raw)
	if err != nil {
		return soapAnswer{}, err
	}
	if ans.isFault {
		return soapAnswer{}, &soapFaultError{code: ans.faultCode}
	}
	if resp.StatusCode != http.StatusOK || ans.action != action+"Response" {
		return soapAnswer{}, errSOAPInvalid
	}
	return ans, nil
}

func soapGetExternalIP(ctx context.Context, client *http.Client, svc upnpService, timeout time.Duration) (netip.Addr, error) {
	ans, err := soapCall(ctx, client, svc, "GetExternalIPAddress", nil, timeout)
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(ans.externalIP))
	if err != nil || !ip.Is4() {
		return netip.Addr{}, errSOAPInvalid
	}
	return ip, nil
}

func soapGetMappingEntry(ctx context.Context, client *http.Client, svc upnpService, port uint16, timeout time.Duration) (soapAnswer, error) {
	return soapCall(ctx, client, svc, "GetSpecificPortMappingEntry", []soapField{
		{name: "NewRemoteHost", value: ""},
		{name: "NewExternalPort", value: strconv.FormatUint(uint64(port), 10)},
		{name: "NewProtocol", value: "UDP"},
	}, timeout)
}

func soapAddMapping(ctx context.Context, client *http.Client, svc upnpService, r Request, extPort uint16, timeout time.Duration) error {
	_, err := soapCall(ctx, client, svc, "AddPortMapping", []soapField{
		{name: "NewRemoteHost", value: ""},
		{name: "NewExternalPort", value: strconv.FormatUint(uint64(extPort), 10)},
		{name: "NewProtocol", value: "UDP"},
		{name: "NewInternalPort", value: strconv.FormatUint(uint64(r.Port), 10)},
		{name: "NewInternalClient", value: r.Source.String()},
		{name: "NewEnabled", value: "1"},
		{name: "NewPortMappingDescription", value: "zedhub"},
		{name: "NewLeaseDuration", value: strconv.FormatInt(int64(RequestedLease/time.Second), 10)},
	}, timeout)
	return err
}

func soapDeleteMapping(ctx context.Context, client *http.Client, svc upnpService, extPort uint16, timeout time.Duration) error {
	_, err := soapCall(ctx, client, svc, "DeletePortMapping", []soapField{
		{name: "NewRemoteHost", value: ""},
		{name: "NewExternalPort", value: strconv.FormatUint(uint64(extPort), 10)},
		{name: "NewProtocol", value: "UDP"},
	}, timeout)
	return err
}

func soapRandomPort(tried []uint16) (uint16, error) {
	for range 16 {
		n, err := rand.Int(rand.Reader, soapRandSpan)
		if err != nil {
			return 0, err
		}
		v := n.Int64()
		if v < 0 || v > soapRandPortMax-soapRandPortMin {
			return 0, errSOAPInvalid
		}
		p := uint16(soapRandPortMin + v) // #nosec G115 -- range checked above.
		if !slices.Contains(tried, p) {
			return p, nil
		}
	}
	return 0, errSOAPInvalid
}
