package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/cli/localclient"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
)

const maxExitNodes = controlproto.MaxPeersPerView

type exitResult struct {
	Exits []exitNode `json:"exits"`
}

type exitNode struct {
	NodeID   string   `json:"nodeID"`
	Name     string   `json:"name"`
	Families []string `json:"families"`
	Selected bool     `json:"selected"`
}

func decodeExits(b json.RawMessage) (exitResult, bool) {
	var out exitResult
	if localclient.Decode(b, &out) != nil || out.Exits == nil || len(out.Exits) > maxExitNodes {
		return exitResult{}, false
	}
	for _, e := range out.Exits {
		if controlproto.ValidateCanonicalUUID(e.NodeID) != nil || len(e.Families) == 0 ||
			slices.ContainsFunc(e.Families, func(f string) bool { return f != "ipv4" && f != "ipv6" }) {
			return exitResult{}, false
		}
	}
	return out, true
}

func (r Runner) renderExit(c command, b json.RawMessage) int {
	exits, ok := decodeExits(b)
	if !ok {
		return r.failure(c.method, 1, "invalid daemon exit response")
	}
	if c.json {
		return r.jsonOutput(exits, 0)
	}
	return r.output(diag.Redact(exitText(c, exits)))
}

func exitText(c command, exits exitResult) string {
	var text strings.Builder
	switch c.action {
	case "set":
		fmt.Fprintf(&text, "Internet traffic of this host now goes through %s only.\n", safeText(c.target))
		text.WriteString("The exit node can read everything that an application does not encrypt itself.\n")
		if c.allowLAN {
			text.WriteString("The local network stays reachable directly.\n")
		} else {
			text.WriteString("The local network is blocked. To keep it reachable, use --allow-lan.\n")
		}
		text.WriteString("If the exit node is not available, the traffic is blocked. To send it directly again, run: zedhub exit clear\n")
	case "clear":
		text.WriteString("No exit node is selected. Internet traffic leaves this host directly.\n")
	default:
		if len(exits.Exits) == 0 {
			return "No exit node is available to this node.\n"
		}
		fmt.Fprintf(&text, "Exit nodes (%d):\n", len(exits.Exits))
		for _, e := range exits.Exits {
			selected := ""
			if e.Selected {
				selected = " (selected)"
			}
			fmt.Fprintf(&text, "  %s %s: %s%s\n", e.NodeID, safeText(e.Name), strings.Join(e.Families, ", "), selected)
		}
	}
	return text.String()
}

func writeExitStatus(text *strings.Builder, s statusResult) {
	if len(s.ExitOffered) != 0 {
		fmt.Fprintf(text, "Offered as an exit node: %s (%s)\n", strings.Join(s.ExitOffered, ", "), offerText(s.ExitOfferedState, "each address family needs approval", "exit nodes"))
	}
	if len(s.ExitForwardingOff) != 0 {
		fmt.Fprintf(text, "This host does not forward %s. An exit node needs it: enable forwarding with sysctl.\n", strings.Join(s.ExitForwardingOff, " and "))
	}
	if s.ExitState == "" {
		return
	}
	node := s.ExitSelected
	if node == "" {
		node = "unknown"
	}
	fmt.Fprintf(text, "Exit node: %s (%s)\n", node, exitStateText(s.ExitState))
	if len(s.ExitBlockedFamilies) != 0 {
		fmt.Fprintf(text, "Blocked, because the exit node does not carry it for this node: %s\n", strings.Join(s.ExitBlockedFamilies, ", "))
	}
	if len(s.ExitDNS) != 0 {
		fmt.Fprintf(text, "Resolvers behind the exit node: %s\n", strings.Join(s.ExitDNS, ", "))
	}
	if s.ExitAllowLAN {
		text.WriteString("The local network is reachable directly.\n")
	}
}

func exitStateText(state string) string {
	switch state {
	case "active":
		return "in use"
	case "offline":
		return "no path to it, internet traffic is blocked"
	case "revoked":
		return "no longer allowed, internet traffic is blocked; select an exit node again or run: zedhub exit clear"
	default:
		return "not in use yet, internet traffic is blocked"
	}
}
