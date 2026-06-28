package shinobi

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Source is a single passive data provider. A source is just data plus a Run
// closure, so adding one means appending a struct literal to AllSources.
//
//	Key       — config/env key required ("" means free, no key)
//	Recursive — accepts an arbitrary hostname as input, so it can be re-queried
//	            on discovered subdomains in --recursive mode
type Source struct {
	Name      string
	Key       string
	Recursive bool
	Run       func(ctx context.Context, domain string, s *Session) ([]string, error)
}

// Free reports whether the source needs no API key.
func (s Source) Free() bool { return s.Key == "" }

// AllSources returns every registered source in display order.
func AllSources() []Source {
	return []Source{
		{Name: "crtsh", Recursive: true, Run: srcCrtsh},
		{Name: "hackertarget", Recursive: true, Run: srcHackertarget},
		{Name: "alienvault", Recursive: true, Run: srcAlienvault},
		{Name: "anubis", Recursive: true, Run: srcAnubis},
		{Name: "rapiddns", Recursive: true, Run: srcRapiddns},
		{Name: "certspotter", Recursive: true, Run: srcCertspotter},
		{Name: "wayback", Recursive: true, Run: srcWayback},
		{Name: "urlscan", Recursive: true, Run: srcUrlscan},
		{Name: "subdomaincenter", Recursive: true, Run: srcSubdomainCenter},
		{Name: "virustotal", Key: "virustotal", Recursive: true, Run: srcVirusTotal},
		{Name: "securitytrails", Key: "securitytrails", Run: srcSecurityTrails},
		{Name: "shodan", Key: "shodan", Run: srcShodan},
		{Name: "binaryedge", Key: "binaryedge", Recursive: true, Run: srcBinaryEdge},
	}
}

// hostFromURL extracts the hostname from a full URL string.
func hostFromURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Hostname()
	}
	return ""
}

// ---- Free sources -----------------------------------------------------------

func srcCrtsh(ctx context.Context, domain string, s *Session) ([]string, error) {
	var rows []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := s.GetJSON(ctx, "https://crt.sh/?q=%25."+domain+"&output=json", nil, &rows); err != nil {
		return nil, err
	}
	var names []string
	for _, r := range rows {
		for _, line := range strings.Split(r.NameValue, "\n") {
			names = append(names, line)
		}
		if r.CommonName != "" {
			names = append(names, r.CommonName)
		}
	}
	return names, nil
}

func srcHackertarget(ctx context.Context, domain string, s *Session) ([]string, error) {
	text, err := s.GetText(ctx, "https://api.hackertarget.com/hostsearch/?q="+domain, nil)
	if err != nil {
		return nil, err
	}
	if strings.Contains(text, "API count exceeded") || strings.Contains(strings.ToLower(text), "error") {
		return nil, nil
	}
	var names []string
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, ','); i >= 0 {
			names = append(names, line[:i])
		}
	}
	return names, nil
}

func srcAlienvault(ctx context.Context, domain string, s *Session) ([]string, error) {
	var resp struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	url := "https://otx.alienvault.com/api/v1/indicators/domain/" + domain + "/passive_dns"
	if err := s.GetJSON(ctx, url, nil, &resp); err != nil {
		return nil, err
	}
	var names []string
	for _, r := range resp.PassiveDNS {
		names = append(names, r.Hostname)
	}
	return names, nil
}

func srcAnubis(ctx context.Context, domain string, s *Session) ([]string, error) {
	var names []string
	if err := s.GetJSON(ctx, "https://jldc.me/anubis/subdomains/"+domain, nil, &names); err != nil {
		return nil, err
	}
	return names, nil
}

func srcRapiddns(ctx context.Context, domain string, s *Session) ([]string, error) {
	html, err := s.GetText(ctx, "https://rapiddns.io/subdomain/"+domain+"?full=1", nil)
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`<td>([\w.\-]+\.` + regexp.QuoteMeta(domain) + `)</td>`)
	var names []string
	for _, m := range re.FindAllStringSubmatch(html, -1) {
		names = append(names, m[1])
	}
	return names, nil
}

func srcCertspotter(ctx context.Context, domain string, s *Session) ([]string, error) {
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	url := "https://api.certspotter.com/v1/issuances?domain=" + domain +
		"&include_subdomains=true&expand=dns_names"
	if err := s.GetJSON(ctx, url, nil, &rows); err != nil {
		return nil, err
	}
	var names []string
	for _, r := range rows {
		names = append(names, r.DNSNames...)
	}
	return names, nil
}

func srcWayback(ctx context.Context, domain string, s *Session) ([]string, error) {
	var rows [][]string
	url := "https://web.archive.org/cdx/search/cdx?url=*." + domain +
		"/*&output=json&fl=original&collapse=urlkey&limit=50000"
	if err := s.GetJSON(ctx, url, nil, &rows); err != nil {
		return nil, err
	}
	var names []string
	for i, row := range rows {
		if i == 0 || len(row) == 0 { // first row is the column header
			continue
		}
		if h := hostFromURL(row[0]); h != "" {
			names = append(names, h)
		}
	}
	return names, nil
}

func srcUrlscan(ctx context.Context, domain string, s *Session) ([]string, error) {
	var resp struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
				URL    string `json:"url"`
			} `json:"page"`
		} `json:"results"`
	}
	headers := map[string]string{}
	if k := s.Keys["urlscan"]; k != "" {
		headers["API-Key"] = k
	}
	url := "https://urlscan.io/api/v1/search/?q=domain:" + domain + "&size=10000"
	if err := s.GetJSON(ctx, url, headers, &resp); err != nil {
		return nil, err
	}
	var names []string
	for _, r := range resp.Results {
		if r.Page.Domain != "" {
			names = append(names, r.Page.Domain)
		}
		if r.Page.URL != "" {
			names = append(names, r.Page.URL)
		}
	}
	return names, nil
}

func srcSubdomainCenter(ctx context.Context, domain string, s *Session) ([]string, error) {
	var names []string
	if err := s.GetJSON(ctx, "https://api.subdomain.center/?domain="+domain, nil, &names); err != nil {
		return nil, err
	}
	return names, nil
}

// ---- API-key sources --------------------------------------------------------

func srcVirusTotal(ctx context.Context, domain string, s *Session) ([]string, error) {
	var names []string
	next := "https://www.virustotal.com/api/v3/domains/" + domain + "/subdomains?limit=1000"
	headers := map[string]string{"x-apikey": s.Keys["virustotal"]}
	for i := 0; i < 5 && next != ""; i++ {
		var resp struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			Links struct {
				Next string `json:"next"`
			} `json:"links"`
		}
		if err := s.GetJSON(ctx, next, headers, &resp); err != nil {
			if i == 0 {
				return nil, err
			}
			break
		}
		for _, d := range resp.Data {
			names = append(names, d.ID)
		}
		next = resp.Links.Next
	}
	return names, nil
}

func srcSecurityTrails(ctx context.Context, domain string, s *Session) ([]string, error) {
	var resp struct {
		Subdomains []string `json:"subdomains"`
	}
	url := "https://api.securitytrails.com/v1/domain/" + domain + "/subdomains?children_only=false"
	headers := map[string]string{"APIKEY": s.Keys["securitytrails"]}
	if err := s.GetJSON(ctx, url, headers, &resp); err != nil {
		return nil, err
	}
	var names []string
	for _, sub := range resp.Subdomains {
		names = append(names, sub+"."+domain)
	}
	return names, nil
}

func srcShodan(ctx context.Context, domain string, s *Session) ([]string, error) {
	var resp struct {
		Subdomains []string `json:"subdomains"`
	}
	url := "https://api.shodan.io/dns/domain/" + domain + "?key=" + s.Keys["shodan"]
	if err := s.GetJSON(ctx, url, nil, &resp); err != nil {
		return nil, err
	}
	var names []string
	for _, sub := range resp.Subdomains {
		names = append(names, sub+"."+domain)
	}
	return names, nil
}

func srcBinaryEdge(ctx context.Context, domain string, s *Session) ([]string, error) {
	var names []string
	headers := map[string]string{"X-Key": s.Keys["binaryedge"]}
	for page := 1; page <= 10; page++ {
		var resp struct {
			Events   []string `json:"events"`
			PageSize int      `json:"pagesize"`
		}
		url := "https://api.binaryedge.io/v2/query/domains/subdomain/" + domain +
			"?page=" + strconv.Itoa(page)
		if err := s.GetJSON(ctx, url, headers, &resp); err != nil {
			if page == 1 {
				return nil, err
			}
			break
		}
		names = append(names, resp.Events...)
		if len(resp.Events) < resp.PageSize || resp.PageSize == 0 {
			break
		}
	}
	return names, nil
}
