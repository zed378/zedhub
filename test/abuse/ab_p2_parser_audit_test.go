package abuse

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// phase2Parser is one parser of untrusted input from P2-01 to P2-10. The limit is
// the constant that bounds the input, or the exact size of a fixed-size message.
type phase2Parser struct {
	dir, parse, fuzz, limit string
}

var phase2Parsers = []phase2Parser{
	{"internal/stun", "ParseRequest", "FuzzSTUNParseRequest", "MaxMessageBytes"},
	{"internal/stun", "ParseResponse", "FuzzSTUNParseResponse", "MaxMessageBytes"},
	{"internal/disco", "DecodeEnvelope", "FuzzDiscoDecode", "WireBytes"},
	{"internal/disco", "DecodePlaintext", "FuzzDiscoPlaintext", "PlaintextBytes"},
	{"internal/relayproto", "ReadFrame", "FuzzDecodeRelayFrame", "MaxFramePayloadBytes"},
	{"internal/relayproto", "DecodeRelayState", "FuzzDecodeFetchStateResponse", "MaxStateMessageBytes"},
	{"internal/relayproto", "DecodeRelayProof", "FuzzDecodeFetchStateRequest", "MaxProofMessageBytes"},
	{"internal/relayproto", "ParseChallengeTranscript", "FuzzParseChallengeTranscript", "MaxChallengeTranscriptBytes"},
	{"internal/relaytoken", "Parse", "FuzzParseRelayToken", "MaxWireBytes"},
	{"internal/controlproto", "DecodeAgentMessageForVersion", "FuzzDecodeSetDiscoKeyRequest", "MaxControlMessageBytes"},
	{"internal/agent/portmap", "pcpParseAnswer", "FuzzParsePCPAnswer", "pcpMaxLen"},
	{"internal/agent/portmap", "natpmpParseMap", "FuzzParseNATPMPMap", "natpmpMapLen"},
	{"internal/agent/portmap", "ssdpParseAnswer", "FuzzParseSSDPAnswer", "ssdpMaxDatagram"},
	{"internal/agent/portmap", "upnpParseDescription", "FuzzParseDescription", "upnpMaxDescriptionBytes"},
	{"internal/agent/portmap", "soapParseAnswer", "FuzzParseSOAPAnswer", "soapMaxBodyBytes"},
	{"internal/agent/portmap", "parseDefaultRoute", "FuzzParseDefaultRoute", "maxRouteTable"},
	{"internal/agent/netmon", "parseNetlinkMessages", "FuzzParseNetlinkMessages", "maxNetlinkBytes"},
	{"internal/agent/netmon", "parseIPv4DefaultRoute", "FuzzParseIPv4DefaultRoute", "maxProcRouteBytes"},
	{"internal/agent/netmon", "parseIPv6DefaultRoute", "FuzzParseIPv6DefaultRoute", "maxProcRouteBytes"},
	{"internal/relay/config", "Parse", "FuzzRelayConfig", "MaxConfigBytes"},
}

// Hard rule 9: every parser of network input has a limit and is fuzzed. The test
// reads the syntax tree, so a comment or a string cannot satisfy it.
func TestAB04_Phase2ParsersKeepFuzzTargetAndLimit(t *testing.T) {
	for _, p := range phase2Parsers {
		t.Run(p.dir+"/"+p.parse, func(t *testing.T) {
			declared, tests := packageFuncs(t, filepath.Join("..", "..", filepath.FromSlash(p.dir)))
			if declared[p.parse] == nil {
				t.Fatal("parser is gone; update the list")
			}
			if fuzz := tests[p.fuzz]; fuzz == nil || !fuzz[p.parse] {
				t.Errorf("fuzz target %s does not exist or does not call the parser", p.fuzz)
			}
			for name, used := range tests {
				if strings.HasPrefix(name, "Test") && used[p.parse] && used[p.limit] {
					return
				}
			}
			t.Errorf("no test uses the parser together with its limit %s", p.limit)
		})
	}
}

// packageFuncs returns the functions of a package and of its tests, each with the
// identifiers that it uses.
func packageFuncs(t *testing.T, dir string) (declared, tests map[string]map[string]bool) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in %s (%v)", dir, err)
	}
	declared, tests = map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		into := declared
		if strings.HasSuffix(name, "_test.go") {
			into = tests
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			used := map[string]bool{}
			ast.Inspect(fn, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					used[id.Name] = true
				}
				return true
			})
			into[fn.Name.Name] = used
		}
	}
	return declared, tests
}
