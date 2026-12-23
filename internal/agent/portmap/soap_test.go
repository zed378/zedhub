package portmap

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/diag"
)

func TestSOAPBuildRequestEscapes(t *testing.T) {
	body, err := soapBuildRequest(upnpServiceWANIP2, "AddPortMapping", []soapField{
		{name: "NewPortMappingDescription", value: `zed<hub>&"1"`},
	})
	if err != nil {
		t.Fatalf("soapBuildRequest: %v", err)
	}
	s := string(body)
	if !strings.Contains(s, "zed&lt;hub&gt;&amp;&#34;1&#34;") {
		t.Fatalf("value was not XML-escaped in %q", s)
	}
}

func TestSOAPParseAnswerValid(t *testing.T) {
	okResp := []byte(`<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <u:GetSpecificPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2">
      <NewInternalPort>51820</NewInternalPort>
      <NewInternalClient>127.0.0.1</NewInternalClient>
      <NewEnabled>1</NewEnabled>
      <NewLeaseDuration>3600</NewLeaseDuration>
    </u:GetSpecificPortMappingEntryResponse>
  </s:Body>
</s:Envelope>`)

	ans, err := soapParseAnswer(okResp)
	if err != nil {
		t.Fatalf("soapParseAnswer: %v", err)
	}
	if ans.isFault {
		t.Fatalf("unexpected fault %d", ans.faultCode)
	}
	if ans.action != "GetSpecificPortMappingEntryResponse" {
		t.Fatalf("action = %q", ans.action)
	}
	if ans.internalClient != "127.0.0.1" || ans.internalPort != "51820" || ans.enabled != "1" || ans.leaseDuration != "3600" {
		t.Fatalf("unexpected fields parsed")
	}
	if got := ans.String(); got != diag.Redacted {
		t.Fatalf("String() = %q, want %q", got, diag.Redacted)
	}

	faultResp := []byte(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <s:Fault>
      <faultcode>s:Client</faultcode>
      <detail>
        <UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
          <errorCode>718</errorCode>
        </UPnPError>
      </detail>
    </s:Fault>
  </s:Body>
</s:Envelope>`)
	fans, err := soapParseAnswer(faultResp)
	if err != nil {
		t.Fatalf("soapParseAnswer fault: %v", err)
	}
	if !fans.isFault || fans.faultCode != 718 {
		t.Fatalf("fault = (%v, %d), want (true, 718)", fans.isFault, fans.faultCode)
	}
}

func TestSOAPParseAnswerRejects(t *testing.T) {
	var deep strings.Builder
	for range 34 {
		deep.WriteString("<a>")
	}
	for range 34 {
		deep.WriteString("</a>")
	}

	var many strings.Builder
	many.WriteString("<s:Envelope><s:Body><u:R>")
	for range 4097 {
		many.WriteString("<e/>")
	}
	many.WriteString("</u:R></s:Body></s:Envelope>")

	cases := []struct {
		name string
		body []byte
	}{
		{name: "empty", body: nil},
		{name: "oversized", body: bytes.Repeat([]byte(" "), soapMaxBodyBytes+1)},
		{name: "dtd", body: []byte(`<!DOCTYPE s:Envelope><s:Envelope><s:Body><u:R/></s:Body></s:Envelope>`)},
		{name: "deep nesting", body: []byte(deep.String())},
		{name: "too many elements", body: []byte(many.String())},
		{name: "missing body", body: []byte(`<s:Envelope/>`)},
		{name: "empty body", body: []byte(`<s:Envelope><s:Body/></s:Envelope>`)},
		{name: "fault non-numeric code", body: []byte(`<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>abc</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)},
		{name: "fault missing code", body: []byte(`<s:Envelope><s:Body><s:Fault><detail><UPnPError/></detail></s:Fault></s:Body></s:Envelope>`)},
		{name: "nested field element", body: []byte(`<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress><a>1.2.3.4</a></NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := soapParseAnswer(tc.body); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func FuzzParseSOAPAnswer(f *testing.F) {
	f.Add([]byte(`<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>198.51.100.1</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`))
	f.Add([]byte(`<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>714</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`))
	f.Add([]byte(`<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>`))
	f.Add([]byte(`<!DOCTYPE x>`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		ans, err := soapParseAnswer(data)
		if err != nil {
			return
		}
		if len(data) > soapMaxBodyBytes {
			t.Fatalf("accepted SOAP body of length %d", len(data))
		}
		if ans.isFault {
			if ans.action != "" || ans.faultCode < 0 || ans.faultCode > 99999 {
				t.Fatalf("invalid fault state")
			}
		} else {
			if ans.action == "" || ans.faultCode != 0 {
				t.Fatalf("invalid response state")
			}
		}
		if fmt.Sprint(ans) != diag.Redacted {
			t.Fatal("soapAnswer must format as redacted")
		}
	})
}
