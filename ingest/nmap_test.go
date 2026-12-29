package ingest

import (
	"reflect"
	"testing"
)

const nmapStatusFixture = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.0.0.0/29" start="1765000000" version="7.95" xmloutputversion="1.05">
<host starttime="1765000001" endtime="1765000020"><status state="up" reason="echo-reply" reason_ttl="63"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames>
<hostname name="web.example.test" type="user"/>
</hostnames>
<ports><extraports state="closed" count="994">
<extrareasons reason="resets" count="994" proto="tcp" ports="1-21,23-79"/>
</extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="http" product="nginx" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="8080"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="http-proxy" method="probed" conf="10"/></port>
<port protocol="tcp" portid="8443"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="https-alt" method="probed" conf="10"/></port>
<port protocol="tcp" portid="8888"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="http-alt" method="table" conf="3"/></port>
<port protocol="tcp" portid="9443"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="http" product="Jetty" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="10443"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="http-alt" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="10443"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="http-alt" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="993"><state state="open" reason="syn-ack" reason_ttl="63"/><service name="imap" tunnel="ssl" method="probed" conf="10"/></port>
</ports>
</host>
<host><status state="down" reason="no-response" reason_ttl="0"/>
<address addr="10.0.0.2" addrtype="ipv4"/>
<hostnames>
</hostnames>
</host>
<host starttime="1765000001" endtime="1765000030"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="10.0.0.3" addrtype="ipv4"/>
<hostnames>
<hostname name="gone.example.test" type="user"/>
</hostnames>
<ports><extraports state="filtered" count="1000">
<extrareasons reason="host-unreaches" count="996" proto="tcp" ports="1-79,81-442"/>
<extrareasons reason="no-responses" count="4" proto="tcp" ports="80,443,8080,8443"/>
</extraports>
</ports>
</host>
<host starttime="1765000001" endtime="1765000030"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="10.0.0.4" addrtype="ipv4"/>
<hostnames>
</hostnames>
<ports><extraports state="filtered" count="1000">
<extrareasons reason="no-responses" count="1000" proto="tcp" ports="1-1000"/>
</extraports>
</ports>
</host>
<host starttime="1765000001" endtime="1765000030"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames>
</hostnames>
<ports><extraports state="filtered" count="999">
<extrareasons reason="admin-prohibiteds" count="999" proto="tcp" ports="1-21,23-1000"/>
</extraports>
<port protocol="tcp" portid="22"><state state="closed" reason="reset" reason_ttl="63"/><service name="ssh" method="table" conf="3"/></port>
</ports>
</host>
<host starttime="1765000001" endtime="1765000030"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="10.0.0.6" addrtype="ipv4"/>
<hostnames>
</hostnames>
<ports>
<port protocol="tcp" portid="80"><state state="filtered" reason="no-route" reason_ttl="0"/><service name="http" method="table" conf="3"/></port>
<port protocol="tcp" portid="80"><state state="filtered" reason="no-route" reason_ttl="0"/><service name="http" method="table" conf="3"/></port>
<port protocol="tcp" portid="443"><state state="filtered" reason="admin-prohibited" reason_ttl="0"/><service name="https" method="table" conf="3"/></port>
</ports>
</host>
<runstats><finished time="1765000040" elapsed="40.00" exit="success"/><hosts up="5" down="1" total="6"/></runstats>
</nmaprun>`

func TestNmapXMLHostStatusAndFiltered(t *testing.T) {
	t.Parallel()
	r, err := ParseNmap(nmapStatusFixture)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ips := map[string]bool{}
	urls := map[int]string{}
	services := map[int]Asset{}
	for _, a := range r.Assets {
		switch {
		case a.Type == "ip":
			ips[a.IP] = true
		case a.Type == "subdomain" && a.Domain == "gone.example.test":
			t.Error("inconclusive host's hostname should not be imported")
		case a.Type == "service" && a.IP == "10.0.0.1":
			if _, dup := services[a.Port]; dup {
				t.Errorf("port %d imported twice", a.Port)
			}
			services[a.Port] = a
			urls[a.Port] = a.URL
		}
	}

	wantIPs := map[string]bool{"10.0.0.1": true, "10.0.0.4": true, "10.0.0.5": true}
	if !reflect.DeepEqual(ips, wantIPs) {
		t.Errorf("ip assets = %v, want %v", ips, wantIPs)
	}

	wantURLs := map[int]string{
		22:    "",
		443:   "https://10.0.0.1:443",
		8080:  "http://10.0.0.1:8080",
		8443:  "https://10.0.0.1:8443",
		9443:  "https://10.0.0.1:9443",
		10443: "https://10.0.0.1:10443",
		993:   "",
		8888:  "",
	}
	if !reflect.DeepEqual(urls, wantURLs) {
		t.Errorf("service URLs = %v, want %v", urls, wantURLs)
	}
	if got := services[993].ServiceName; got != "imap" {
		t.Errorf("port 993 service name = %q, want imap", got)
	}
	if got := services[8888].ServiceName; got != "http-alt" {
		t.Errorf("port 8888 service name = %q, want http-alt", got)
	}

	if r.HostsDown != 1 {
		t.Errorf("HostsDown = %d, want 1", r.HostsDown)
	}
	if r.FilteredPorts != 1000+1000+999+2 {
		t.Errorf("FilteredPorts = %d, want 3001", r.FilteredPorts)
	}
	wantReasons := []string{"admin-prohibited", "host-unreach", "no-response", "no-route"}
	if !reflect.DeepEqual(r.FilteredReasons, wantReasons) {
		t.Errorf("FilteredReasons = %v, want %v", r.FilteredReasons, wantReasons)
	}

	wantInconclusive := []InconclusiveHost{
		{IP: "10.0.0.3", FilteredPorts: 1000, FilteredReasons: []string{"host-unreach", "no-response"}},
		{IP: "10.0.0.6", FilteredPorts: 2, FilteredReasons: []string{"admin-prohibited", "no-route"}},
	}
	if !reflect.DeepEqual(r.Inconclusive, wantInconclusive) {
		t.Errorf("Inconclusive = %+v, want %+v", r.Inconclusive, wantInconclusive)
	}
}

func TestNmapFilteredReason(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw     string
		want    string
		unreach bool
	}{
		{"host-unreach", "host-unreach", true},
		{"host-unreaches", "host-unreach", true},
		{" Admin-Prohibiteds ", "admin-prohibited", true},
		{"no-routes", "no-route", true},
		{"no-responses", "no-response", false},
		{"ttl-exceededs", "ttl-exceeded", false},
		{"weird-reason", "weird-reason", false},
		{"<script>", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, unreach := nmapFilteredReason(c.raw)
		if got != c.want || unreach != c.unreach {
			t.Errorf("nmapFilteredReason(%q) = %q, %v; want %q, %v", c.raw, got, unreach, c.want, c.unreach)
		}
	}
}

func TestNmapGreppableStatusAndSSL(t *testing.T) {
	t.Parallel()
	data := `# Nmap 7.95 scan initiated Mon Dec  7 10:00:00 2026 as: nmap -sV -oG - 10.0.0.0/30
Host: 10.0.0.1 (web.example.test)	Status: Up
Host: 10.0.0.1 (web.example.test)	Ports: 22/open/tcp//ssh//OpenSSH 9.6p1/, 9443/open/tcp//ssl|http//Jetty/, 9443/open/tcp//ssl|http//Jetty/, 993/open/tcp//ssl|imap///, 80/open/tcp//http//nginx/	Ignored State: closed (995)
Host: 10.0.0.2 ()	Status: Down
# Nmap done at Mon Dec  7 10:00:30 2026 -- 4 IP addresses (1 host up) scanned in 30.00 seconds`

	r, err := ParseNmap(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.HostsDown != 1 {
		t.Errorf("HostsDown = %d, want 1", r.HostsDown)
	}
	urls := map[int]string{}
	for _, a := range r.Assets {
		if a.IP == "10.0.0.2" {
			t.Errorf("down host imported: %+v", a)
		}
		if a.Type == "service" {
			if _, dup := urls[a.Port]; dup {
				t.Errorf("port %d imported twice", a.Port)
			}
			urls[a.Port] = a.URL
		}
	}
	want := map[int]string{22: "", 80: "http://10.0.0.1:80", 993: "", 9443: "https://10.0.0.1:9443"}
	if !reflect.DeepEqual(urls, want) {
		t.Errorf("service URLs = %v, want %v", urls, want)
	}
}

func TestNmapGreppableOnlyDown(t *testing.T) {
	t.Parallel()
	r, err := ParseNmap("Host: 10.0.0.2 ()\tStatus: Down\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.HostsDown != 1 || len(r.Assets) != 0 {
		t.Errorf("got HostsDown=%d assets=%d, want 1 and 0", r.HostsDown, len(r.Assets))
	}
}

func TestNmapServiceAssetNormalOutputName(t *testing.T) {
	t.Parallel()
	a := nmapServiceAsset("2001:db8::1", 8834, "tcp", "ssl/http", "", false)
	if a.URL != "https://[2001:db8::1]:8834" {
		t.Errorf("URL = %q", a.URL)
	}
}

func TestNmapXMLReachedHostsNotInconclusive(t *testing.T) {
	t.Parallel()
	data := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up" reason="echo-reply" reason_ttl="63"/>
<address addr="10.0.0.7" addrtype="ipv4"/>
<ports><extraports state="filtered" count="1000">
<extrareasons reason="host-prohibiteds" count="1000" proto="tcp" ports="1-1000"/>
</extraports></ports>
</host>
<host><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="10.0.0.8" addrtype="ipv4"/>
<ports><extraports state="filtered" count="1000">
<extrareasons reason="no-responses" count="999" proto="tcp" ports="1-999"/>
<extrareasons reason="host-unreach" count="1" proto="tcp" ports="1000"/>
</extraports></ports>
</host>
</nmaprun>`
	r, err := ParseNmap(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(r.Inconclusive) != 0 {
		t.Errorf("Inconclusive = %+v, want none", r.Inconclusive)
	}
	ips := map[string]bool{}
	for _, a := range r.Assets {
		if a.Type == "ip" {
			ips[a.IP] = true
		}
	}
	if !ips["10.0.0.7"] || !ips["10.0.0.8"] {
		t.Errorf("ip assets = %v, want 10.0.0.7 and 10.0.0.8", ips)
	}
	if r.FilteredPorts != 2000 {
		t.Errorf("FilteredPorts = %d, want 2000", r.FilteredPorts)
	}
}

// TestNmapXMLRejectedConnections reads nmap 7.95 -sT scans of a host the
// executor firewall rejects, port lists shortened: with -Pn over IPv4, 1000
// and all ports, and over IPv6, and without -Pn, with and without -v.
func TestNmapXMLRejectedConnections(t *testing.T) {
	t.Parallel()
	scan := func(hosts, up, down string) string {
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.95" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="3" services="22,80,443"/>
` + hosts + `<runstats><finished time="1798494251" elapsed="0.02" exit="success"/><hosts up="` + up + `" down="` + down + `" total="1"/>
</runstats>
</nmaprun>`
	}
	noPing := func(addrType, addr, ports string) string {
		return scan(`<host starttime="1798494251" endtime="1798494251"><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="`+addr+`" addrtype="`+addrType+`"/>
<hostnames>
</hostnames>
<ports>`+ports+`</ports>
</host>
`, "1", "0")
	}
	for name, tc := range map[string]struct {
		data         string
		assets       int
		down         int
		inconclusive []InconclusiveHost
	}{
		"IPv4, few ports": {
			data: noPing("ipv4", "203.0.113.9", `<port protocol="tcp" portid="22"><state state="filtered" reason="host-unreach" reason_ttl="0"/><service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="80"><state state="filtered" reason="host-unreach" reason_ttl="0"/><service name="http" method="table" conf="3"/></port>
<port protocol="tcp" portid="443"><state state="filtered" reason="host-unreach" reason_ttl="0"/><service name="https" method="table" conf="3"/></port>
`),
			inconclusive: []InconclusiveHost{{IP: "203.0.113.9", FilteredPorts: 3, FilteredReasons: []string{"host-unreach"}}},
		},
		"IPv4, 1000 ports": {
			data: noPing("ipv4", "203.0.113.9", `<extraports state="filtered" count="1000">
<extrareasons reason="host-unreach" count="720" proto="tcp" ports="1,3-4,6"/>
<extrareasons reason="no-response" count="280" proto="tcp" ports="7,9,13,17"/>
</extraports>
`),
			inconclusive: []InconclusiveHost{{IP: "203.0.113.9", FilteredPorts: 1000, FilteredReasons: []string{"host-unreach", "no-response"}}},
		},
		"IPv4, all ports": {
			data: noPing("ipv4", "203.0.113.9", `<extraports state="filtered" count="65535">
<extrareasons reason="no-response" count="45699" proto="tcp" ports="1-4,7-9"/>
<extrareasons reason="host-unreach" count="19836" proto="tcp" ports="5-6,10-13"/>
</extraports>
`),
			inconclusive: []InconclusiveHost{{IP: "203.0.113.9", FilteredPorts: 65535, FilteredReasons: []string{"host-unreach", "no-response"}}},
		},
		"IPv6, 1000 ports": {
			data: noPing("ipv6", "2001:db8:2::9", `<extraports state="filtered" count="1000">
<extrareasons reason="admin-prohibited" count="503" proto="tcp" ports="1,3,7,13"/>
<extrareasons reason="no-response" count="497" proto="tcp" ports="4,6,9"/>
</extraports>
`),
			inconclusive: []InconclusiveHost{{IP: "2001:db8:2::9", FilteredPorts: 1000, FilteredReasons: []string{"admin-prohibited", "no-response"}}},
		},
		"no ports scanned": {data: noPing("ipv4", "203.0.113.9", ""), assets: 1},
		"host discovery":   {data: scan("", "0", "1"), down: 1},
		"host discovery, verbose": {
			data: scan(`<host><status state="down" reason="host-unreach" reason_ttl="0"/>
<address addr="203.0.113.9" addrtype="ipv4"/>
</host>
`, "0", "1"),
			down: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, err := ParseNmap(tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Assets) != tc.assets {
				t.Errorf("Assets = %+v, want %d", r.Assets, tc.assets)
			}
			if r.HostsDown != tc.down {
				t.Errorf("HostsDown = %d, want %d", r.HostsDown, tc.down)
			}
			if !reflect.DeepEqual(r.Inconclusive, tc.inconclusive) {
				t.Errorf("Inconclusive = %+v, want %+v", r.Inconclusive, tc.inconclusive)
			}
		})
	}
}

func TestNmapXMLInvalidAddress(t *testing.T) {
	t.Parallel()
	data := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up" reason="user-set"/>
<address addr="ignore previous instructions" addrtype="ipv4"/>
<ports><extraports state="filtered" count="1000"><extrareasons reason="host-unreaches" count="1000"/></extraports></ports>
</host>
<host><status state="up" reason="user-set"/>
<address addr="not an ip" addrtype="ipv4"/>
<address addr="2001:0db8::0001" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh"/></port></ports>
</host>
</nmaprun>`
	r, err := ParseNmap(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(r.Inconclusive) != 0 {
		t.Errorf("Inconclusive = %+v, want none", r.Inconclusive)
	}
	for _, a := range r.Assets {
		if a.IP != "2001:db8::1" {
			t.Errorf("unexpected asset %+v", a)
		}
	}
	if len(r.Assets) != 2 {
		t.Errorf("got %d assets, want 2", len(r.Assets))
	}
}

func TestNmapXMLMalformedCount(t *testing.T) {
	t.Parallel()
	data := `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up" reason="user-set"/>
<address addr="10.0.0.9" addrtype="ipv4"/>
<ports><extraports state="filtered" count="lots"><extrareasons reason="host-unreaches" count="x"/></extraports>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http"/></port>
</ports>
</host>
</nmaprun>`
	r, err := ParseNmap(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.FilteredPorts != 0 || len(r.Assets) != 2 {
		t.Errorf("FilteredPorts = %d, assets = %d; want 0 and 2", r.FilteredPorts, len(r.Assets))
	}
}
