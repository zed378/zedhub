package portmap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/diag"
)

const (
	upnpMaxHeaderBytes      = 8192
	upnpMaxDescriptionBytes = 65536
	upnpMaxXMLDepth         = 32
	upnpMaxXMLElements      = 4096
	upnpDefaultHTTPTimeout  = 3 * time.Second
	upnpUndoTimeout         = time.Second

	upnpServiceWANIP2  = "urn:schemas-upnp-org:service:WANIPConnection:2"
	upnpServiceWANIP1  = "urn:schemas-upnp-org:service:WANIPConnection:1"
	upnpServiceWANPPP1 = "urn:schemas-upnp-org:service:WANPPPConnection:1"
)

var (
	errUPnPRedirect = errors.New("portmap: redirect refused")
	errUPnPRead     = errors.New("portmap: read failed")
	errUPnPTooLarge = errors.New("portmap: response too large")
	errUPnPXML      = errors.New("portmap: invalid xml")
)

type upnpClient struct {
	search      netip.AddrPort
	retryDelay  time.Duration
	ssdpTimeout time.Duration
	httpTimeout time.Duration
}

// NewUPnP returns a UPnP-IGD Client sending SSDP searches to search.
// The zero value uses 239.255.255.250:1900.
func NewUPnP(search netip.AddrPort) Client {
	if !search.IsValid() {
		search = ssdpDefaultSearch
	}
	return &upnpClient{search: search}
}

func (*upnpClient) String() string             { return diag.Redacted }
func (*upnpClient) GoString() string           { return diag.Redacted }
func (*upnpClient) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (*upnpClient) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

func (*upnpClient) Protocol() Protocol { return ProtocolUPnP }

func (c *upnpClient) getRetryDelay() time.Duration {
	if c.retryDelay > 0 {
		return c.retryDelay
	}
	return ssdpDefaultRetryDelay
}

func (c *upnpClient) getSSDPTimeout() time.Duration {
	if c.ssdpTimeout > 0 {
		return c.ssdpTimeout
	}
	return ssdpDefaultTimeout
}

func (c *upnpClient) getHTTPTimeout() time.Duration {
	if c.httpTimeout > 0 {
		return c.httpTimeout
	}
	return upnpDefaultHTTPTimeout
}

type upnpService struct {
	serviceType string
	controlURL  *url.URL
}

func (upnpService) String() string             { return diag.Redacted }
func (upnpService) GoString() string           { return diag.Redacted }
func (upnpService) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (upnpService) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

func upnpValidateRequest(r Request) bool {
	return r.Gateway.Is4() && !r.Gateway.IsUnspecified() &&
		r.Source.Is4() && !r.Source.IsUnspecified() &&
		r.Port != 0
}

func upnpNewHTTPClient(source, gateway netip.Addr, port uint16, timeout time.Duration) (*http.Client, *http.Transport) {
	dialAddr := net.JoinHostPort(gateway.String(), strconv.Itoa(int(port)))
	dialer := &net.Dialer{
		Control:   bypass.Control,
		LocalAddr: &net.TCPAddr{IP: source.AsSlice(), Port: 0},
		Timeout:   timeout,
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: upnpMaxHeaderBytes,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// Ignore the requested address and dial only the gateway and location port (AB-07).
			return dialer.DialContext(ctx, "tcp4", dialAddr)
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errUPnPRedirect
		},
	}
	return client, tr
}

func upnpReadLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, errUPnPRead
	}
	if int64(len(data)) > limit {
		return nil, errUPnPTooLarge
	}
	return data, nil
}

func upnpNewXMLDecoder(data []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.CharsetReader = nil
	return dec
}

func upnpServiceRank(serviceType string) int {
	switch serviceType {
	case upnpServiceWANIP2:
		return 0
	case upnpServiceWANIP1:
		return 1
	case upnpServiceWANPPP1:
		return 2
	default:
		return -1
	}
}

func upnpResolveControlURL(location *url.URL, rawControl string) (*url.URL, error) {
	if location == nil || rawControl == "" || ssdpHasControl(rawControl) || strings.Contains(rawControl, "#") {
		return nil, errUPnPXML
	}
	ref, err := url.Parse(rawControl)
	if err != nil || ref.Fragment != "" || ref.RawFragment != "" {
		return nil, errUPnPXML
	}
	resolved := location.ResolveReference(ref)
	if resolved.Scheme != "http" || resolved.Opaque != "" || resolved.User != nil ||
		resolved.Fragment != "" || resolved.RawFragment != "" {
		return nil, errUPnPXML
	}
	s := resolved.String()
	if len(s) == 0 || len(s) > ssdpMaxLocationLen || ssdpHasControl(s) || strings.Contains(s, "#") {
		return nil, errUPnPXML
	}
	locHost, locPort, err := ssdpLocationHostPort(location)
	if err != nil {
		return nil, errUPnPXML
	}
	resHost, resPort, err := ssdpLocationHostPort(resolved)
	if err != nil || resHost != locHost || resPort != locPort {
		return nil, errUPnPXML
	}
	return resolved, nil
}

// upnpParseDescription selects the highest-preference WAN connection service
// using strict XML limits and resolves controlURL against location (AB-04, AB-07).
func upnpParseDescription(data []byte, location *url.URL) (upnpService, error) {
	if len(data) == 0 || len(data) > upnpMaxDescriptionBytes || location == nil {
		return upnpService{}, errUPnPXML
	}
	dec := upnpNewXMLDecoder(data)

	depth := 0
	elements := 0
	serviceDepth := 0
	fieldDepth := 0
	fieldKind := 0 // 1=serviceType, 2=controlURL

	var curType, curCtl strings.Builder
	bestRank := 3
	var bestType, bestCtl string

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return upnpService{}, errUPnPXML
		}
		switch t := tok.(type) {
		case xml.Directive:
			return upnpService{}, errUPnPXML
		case xml.StartElement:
			depth++
			if depth > upnpMaxXMLDepth {
				return upnpService{}, errUPnPXML
			}
			elements++
			if elements > upnpMaxXMLElements {
				return upnpService{}, errUPnPXML
			}
			if fieldDepth != 0 {
				return upnpService{}, errUPnPXML
			}
			if serviceDepth == 0 && t.Name.Local == "service" {
				serviceDepth = depth
				curType.Reset()
				curCtl.Reset()
			} else if serviceDepth != 0 && depth == serviceDepth+1 {
				switch t.Name.Local {
				case "serviceType":
					fieldDepth = depth
					fieldKind = 1
				case "controlURL":
					fieldDepth = depth
					fieldKind = 2
				}
			}
		case xml.EndElement:
			if fieldDepth != 0 && depth == fieldDepth {
				fieldDepth = 0
				fieldKind = 0
			}
			if serviceDepth != 0 && depth == serviceDepth {
				svcType := strings.TrimSpace(curType.String())
				if rank := upnpServiceRank(svcType); rank >= 0 && rank < bestRank {
					bestRank = rank
					bestType = svcType
					bestCtl = strings.TrimSpace(curCtl.String())
				}
				serviceDepth = 0
			}
			depth--
			if depth < 0 {
				return upnpService{}, errUPnPXML
			}
		case xml.CharData:
			if fieldDepth != 0 && depth == fieldDepth {
				switch fieldKind {
				case 1:
					curType.Write(t)
				case 2:
					curCtl.Write(t)
				}
			}
		}
	}
	if depth != 0 || bestRank == 3 {
		return upnpService{}, errUPnPXML
	}
	ctlURL, err := upnpResolveControlURL(location, bestCtl)
	if err != nil {
		return upnpService{}, errUPnPXML
	}
	return upnpService{serviceType: bestType, controlURL: ctlURL}, nil
}

func upnpFetchDescription(ctx context.Context, client *http.Client, loc *url.URL, timeout time.Duration) ([]byte, error) {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodGet, loc.String(), nil)
	if err != nil {
		return nil, ErrNotOffered
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrNotOffered
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, ErrNotOffered
	}
	data, err := upnpReadLimited(resp.Body, upnpMaxDescriptionBytes)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrNotOffered
	}
	return data, nil
}

func upnpDiscoverService(ctx context.Context, c *upnpClient, r Request) (upnpService, *http.Client, *http.Transport, error) {
	if err := ctx.Err(); err != nil {
		return upnpService{}, nil, nil, err
	}
	loc, err := ssdpDiscover(ctx, r, c.search, c.getRetryDelay(), c.getSSDPTimeout())
	if err != nil {
		return upnpService{}, nil, nil, err
	}
	httpTimeout := c.getHTTPTimeout()
	client, tr := upnpNewHTTPClient(r.Source, r.Gateway, loc.port, httpTimeout)
	desc, err := upnpFetchDescription(ctx, client, loc.url, httpTimeout)
	if err != nil {
		tr.CloseIdleConnections()
		return upnpService{}, nil, nil, err
	}
	svc, err := upnpParseDescription(desc, loc.url)
	if err != nil {
		tr.CloseIdleConnections()
		return upnpService{}, nil, nil, ErrNotOffered
	}
	return svc, client, tr, nil
}

func upnpLeaseFromAnswer(raw string) (time.Duration, error) {
	secs, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil || secs == 0 {
		return 0, ErrRefused
	}
	maxSecs := uint64(RequestedLease / time.Second)
	if secs > maxSecs {
		secs = maxSecs
	}
	return clampLease(time.Duration(secs) * time.Second) // #nosec G115 -- capped to RequestedLease.
}

// upnpUndo deletes a mapping that Map does not return. It also works after ctx
// ended, because the caller does not know the external port.
func upnpUndo(ctx context.Context, client *http.Client, svc upnpService, port uint16) {
	undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), upnpUndoTimeout)
	defer cancel()
	_ = soapDeleteMapping(undo, client, svc, port, upnpUndoTimeout)
}

// upnpEntryClient is the zero address when the answer names no valid client.
func upnpEntryClient(ans soapAnswer) netip.Addr {
	ip, _ := netip.ParseAddr(strings.TrimSpace(ans.internalClient))
	return ip
}

func upnpEntryMatches(ans soapAnswer, r Request) bool {
	if upnpEntryClient(ans) != r.Source {
		return false
	}
	p, err := strconv.ParseUint(strings.TrimSpace(ans.internalPort), 10, 16)
	if err != nil || uint16(p) != r.Port {
		return false
	}
	return true
}

func (c *upnpClient) Map(ctx context.Context, r Request) (Mapping, error) {
	if !upnpValidateRequest(r) {
		return Mapping{}, ErrNotOffered
	}
	svc, client, tr, err := upnpDiscoverService(ctx, c, r)
	if err != nil {
		return Mapping{}, err
	}
	defer tr.CloseIdleConnections()

	timeout := c.getHTTPTimeout()
	extIP, err := soapGetExternalIP(ctx, client, svc, timeout)
	if err != nil {
		if ctx.Err() != nil {
			return Mapping{}, ctx.Err()
		}
		return Mapping{}, ErrNotOffered
	}

	isRenewal := r.External.IsValid() && r.External.Port() != 0
	candidate := r.Port
	maxAttempts := 1 + soapMaxConflictRetries
	if isRenewal {
		candidate = r.External.Port()
		maxAttempts = 1
	}

	tried := make([]uint16, 0, maxAttempts)
	for attempt := range maxAttempts {
		tried = append(tried, candidate)

		// checked means that the router had no foreign mapping on this port.
		checked := false
		if !isRenewal {
			entry, gerr := soapGetMappingEntry(ctx, client, svc, candidate, timeout)
			if gerr == nil && !upnpEntryMatches(entry, r) {
				// Avoid overwriting a foreign mapping; treat like conflict 718.
				if attempt+1 >= maxAttempts {
					return Mapping{}, fmt.Errorf("%w: port conflict", ErrRefused)
				}
				nextPort, rerr := soapRandomPort(tried)
				if rerr != nil {
					return Mapping{}, ErrRefused
				}
				candidate = nextPort
				continue
			}
			if ctx.Err() != nil {
				return Mapping{}, ctx.Err()
			}
			var ferr *soapFaultError
			checked = gerr == nil || errors.As(gerr, &ferr) && ferr.code == soapFaultNoSuchEntry
		}

		aerr := soapAddMapping(ctx, client, svc, r, candidate, timeout)
		if aerr != nil {
			var ferr *soapFaultError
			if !errors.As(aerr, &ferr) && (checked || isRenewal) {
				// Without an answer the mapping may exist, perhaps for ever.
				upnpUndo(ctx, client, svc, candidate)
			}
			if ctx.Err() != nil {
				return Mapping{}, ctx.Err()
			}
			if ferr != nil && ferr.code == soapFaultConflict && !isRenewal && attempt+1 < maxAttempts {
				nextPort, rerr := soapRandomPort(tried)
				if rerr != nil {
					return Mapping{}, ErrRefused
				}
				candidate = nextPort
				continue
			}
			return Mapping{}, fmt.Errorf("%w: add mapping failed", ErrRefused)
		}

		// Verify owner, port, enabled flag and lease before accepting the grant.
		rb, rberr := soapGetMappingEntry(ctx, client, svc, candidate, timeout)
		if rberr != nil {
			upnpUndo(ctx, client, svc, candidate)
			if ctx.Err() != nil {
				return Mapping{}, ctx.Err()
			}
			return Mapping{}, fmt.Errorf("%w: readback failed", ErrRefused)
		}
		if !upnpEntryMatches(rb, r) || strings.TrimSpace(rb.enabled) != "1" {
			if checked || upnpEntryClient(rb) == r.Source {
				upnpUndo(ctx, client, svc, candidate)
			}
			return Mapping{}, fmt.Errorf("%w: readback mismatch", ErrRefused)
		}
		lease, lerr := upnpLeaseFromAnswer(rb.leaseDuration)
		if lerr != nil {
			upnpUndo(ctx, client, svc, candidate)
			return Mapping{}, lerr
		}
		return Mapping{
			External: netip.AddrPortFrom(extIP, candidate),
			Lease:    lease,
		}, nil
	}
	return Mapping{}, ErrRefused
}

func (c *upnpClient) Unmap(ctx context.Context, r Request) error {
	if !upnpValidateRequest(r) || !r.External.IsValid() || r.External.Port() == 0 {
		return ErrNotOffered
	}
	svc, client, tr, err := upnpDiscoverService(ctx, c, r)
	if err != nil {
		return err
	}
	defer tr.CloseIdleConnections()

	timeout := c.getHTTPTimeout()
	extPort := r.External.Port()

	entry, gerr := soapGetMappingEntry(ctx, client, svc, extPort, timeout)
	if gerr == nil {
		if !upnpEntryMatches(entry, r) {
			return nil
		}
	} else {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ferr *soapFaultError
		if errors.As(gerr, &ferr) && ferr.code == soapFaultNoSuchEntry {
			return nil
		}
		// Unreadable entry: proceed with best-effort delete.
	}

	derr := soapDeleteMapping(ctx, client, svc, extPort, timeout)
	if derr == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ferr *soapFaultError
	if errors.As(derr, &ferr) {
		if ferr.code == soapFaultNoSuchEntry {
			return nil
		}
		return fmt.Errorf("%w: delete mapping failed", ErrRefused)
	}
	return ErrNotOffered
}
