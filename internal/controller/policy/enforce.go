package policy

// CodeNotEnforceable refuses a rule that the agents cannot carry out yet.
const CodeNotEnforceable Code = "notEnforceable"

// Enforceable refuses rules beyond the echo permission that a peer view can hold
// today: one bit for a pair of nodes that covers both address families. TCP and
// UDP follow with P3-06 and P3-07. The error is an *Error.
func (p *Policy) Enforceable() error {
	for i := range p.rules {
		if p.rules[i].protocol != Echo {
			return issue(CodeNotEnforceable, join("/allow", i)+"/protocol", -1)
		}
	}
	for i := range p.rules {
		r := &p.rules[i]
		for n := range p.nodes {
			// Two rules may cover the families of a pair together, so the whole
			// policy decides, not this rule alone.
			for f, other := range [2]Family{IPv6, IPv4} {
				if r.from[f]&(1<<n) == 0 {
					continue
				}
				if r.to[f]&^(1<<n)&^p.reach(n, other, Echo, 0) != 0 {
					return issue(CodeNotEnforceable, join("/allow", i), -1)
				}
			}
		}
	}
	return nil
}
