package rule

import (
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/domainset"
	"github.com/sagernet/sing/common/domain"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ RuleItem = (*DomainItem)(nil)

type DomainItem struct {
	matcher     *domain.Matcher
	description string
}

func NewDomainItem(domains []string, domainSuffixes []string) (*DomainItem, error) {
	if slices.Contains(domains, "") {
		return nil, E.New("domain: empty item is not allowed")
	}
	if slices.Contains(domainSuffixes, "") {
		return nil, E.New("domain_suffix: empty item is not allowed")
	}
	var description string
	if dLen := len(domains); dLen > 0 {
		if dLen == 1 {
			description = "domain=" + domains[0]
		} else if dLen > 3 {
			description = "domain=[" + strings.Join(domains[:3], " ") + "...]"
		} else {
			description = "domain=[" + strings.Join(domains, " ") + "]"
		}
	}
	if dsLen := len(domainSuffixes); dsLen > 0 {
		if len(description) > 0 {
			description += " "
		}
		if dsLen == 1 {
			description += "domain_suffix=" + domainSuffixes[0]
		} else if dsLen > 3 {
			description += "domain_suffix=[" + strings.Join(domainSuffixes[:3], " ") + "...]"
		} else {
			description += "domain_suffix=[" + strings.Join(domainSuffixes, " ") + "]"
		}
	}
	matcher, err := domainset.NewMatcher(domains, domainSuffixes)
	if err != nil {
		return nil, err
	}
	return &DomainItem{
		matcher,
		description,
	}, nil
}

func NewRawDomainItem(matcher *domain.Matcher) *DomainItem {
	return &DomainItem{
		matcher,
		"domain/domain_suffix=<binary>",
	}
}

// domainForMatch preserves the destination recovered from FakeIP. Sniffed
// names (including an outer TLS/QUIC name) must not hide that destination
// from domain rules. Without a FakeIP domain, keep the usual sniff priority.
func domainForMatch(metadata *adapter.InboundContext) string {
	if metadata.FakeIP && metadata.Destination.Fqdn != "" {
		return metadata.Destination.Fqdn
	}
	if metadata.Domain != "" {
		return metadata.Domain
	}
	return metadata.Destination.Fqdn
}

func (r *DomainItem) Match(metadata *adapter.InboundContext) bool {
	domainHost := domainForMatch(metadata)
	if domainHost == "" {
		return false
	}
	return r.matcher.Match(strings.ToLower(domainHost))
}

func (r *DomainItem) String() string {
	return r.description
}
