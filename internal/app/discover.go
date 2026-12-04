package app

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Bu dosya, temel keşif hattının üstüne eklenen alt alan adı kaynaklarını
// taşır: hedefe özel kelime öğrenme, DNS kayıt madenciliği, CertSpotter,
// sahipsiz CNAME tespiti ve sanal host keşfi. Hepsi pipeline.go'daki registry
// üzerinden çalışır; kuyruk, zaman aşımı ve hata kaydı ortaktır.

/* ---- Kayıtlı alan adı ve aday kökler ---- */

// İki etiketli genel sonekler. Tam liste (publicsuffix) yerine yaygın olanlar
// tutulur; listede olmayan bir sonek en kötü durumda adayı bir etiket kısa
// gösterir ve kullanıcı onayı olmadan kapsama hiçbir şey girmez.
var twoPart = map[string]bool{}

func init() {
	for _, s := range strings.Fields(`co.uk org.uk gov.uk ac.uk me.uk ltd.uk plc.uk com.tr net.tr org.tr gov.tr edu.tr bel.tr k12.tr av.tr gen.tr web.tr
		com.au net.au org.au gov.au edu.au co.nz org.nz govt.nz co.jp ne.jp or.jp go.jp ac.jp com.br net.br org.br gov.br com.mx com.ar com.co
		co.in net.in org.in gov.in ac.in co.za org.za gov.za com.cn net.cn org.cn gov.cn com.hk com.sg com.my com.ph co.id co.kr or.kr co.il
		com.sa com.eg com.ua com.pl com.ru co.th com.vn com.tw com.pk com.ng co.ke com.pe com.ve com.ec com.uy com.py com.bo com.gt com.do`) {
		twoPart[s] = true
	}
}

// regDomain, bir hostun kayıt edilebilir alan adını döndürür ("a.b.example.co.uk" -> "example.co.uk").
func regDomain(host string) string {
	labels := strings.Split(host, ".")
	n := len(labels)
	if n < 2 {
		return ""
	}
	if n >= 3 && twoPart[labels[n-2]+"."+labels[n-1]] {
		return strings.Join(labels[n-3:], ".")
	}
	return strings.Join(labels[n-2:], ".")
}

// Çok kiracılı servislerin alan adları ilişkili kök sayılmaz; bunlar başka
// şirketlere aittir ve aday listesini kirletir.
var sharedDomains = map[string]bool{}

func init() {
	for _, s := range strings.Fields(`cloudflare.com cloudflare.net cloudflaressl.com cloudfront.net amazonaws.com awsstatic.com azure.com azureedge.net
		azurewebsites.net windows.net microsoft.com office.com live.com outlook.com google.com googleapis.com gstatic.com googleusercontent.com
		google-analytics.com googletagmanager.com doubleclick.net youtube.com ytimg.com facebook.com facebook.net fbcdn.net twitter.com x.com
		linkedin.com licdn.com github.com github.io githubusercontent.com gitlab.com akamai.net akamaized.net akamaiedge.net edgekey.net
		edgesuite.net fastly.net fastlylb.net jsdelivr.net unpkg.com cdnjs.com bootstrapcdn.com jquery.com fontawesome.com typekit.net
		herokuapp.com netlify.app vercel.app pages.dev workers.dev shopify.com myshopify.com zendesk.com salesforce.com force.com hubspot.com
		hs-scripts.com intercom.io intercomcdn.com stripe.com paypal.com recaptcha.net hcaptcha.com sentry.io newrelic.com nr-data.net
		datadoghq.com segment.com segment.io hotjar.com cookiebot.com onetrust.com cookielaw.org wp.com wordpress.com gravatar.com
		incapsula.com imperva.com sucuri.net letsencrypt.org digicert.com sectigo.com globalsign.com apple.com icloud.com`) {
		sharedDomains[s] = true
	}
}

// Candidate, kapsam dışında görülen ve aynı kuruluşa ait olabilecek bir kök
// alan adıdır. Kendiliğinden kapsama girmez; kullanıcı onaylar veya yok sayar.
type Candidate struct {
	Root        string
	First, Last time.Time
	Evidence    []string // kanıt kodları: "cert", "tls", "csp"
	Sample      string   // adın görüldüğü örnek: sertifika adı veya servis
	Ignored     bool     `json:",omitempty"`
}

const maxCandidates = 300

// candidate, kapsam dışı bir adı aday kök olarak kaydeder. Kilit çağırandadır.
func (p *Project) candidate(name, evidence, sample string, now time.Time) {
	name = strings.TrimPrefix(cleanHost(name), "*.")
	if !validHost(name) || p.inScope(name) {
		return
	}
	root := regDomain(name)
	if root == "" || !validHost(root) || sharedDomains[root] || contains(p.Roots, root) {
		return
	}
	for _, r := range p.Roots {
		if strings.HasSuffix(r, "."+root) { // kök zaten bu adayın alt alanı
			return
		}
	}
	if p.Candidates == nil {
		p.Candidates = map[string]*Candidate{}
	}
	c := p.Candidates[root]
	if c == nil {
		if len(p.Candidates) >= maxCandidates {
			return
		}
		c = &Candidate{Root: root, First: now, Sample: clip(sample, 120)}
		p.Candidates[root] = c
	}
	c.Last = now
	if !contains(c.Evidence, evidence) {
		c.Evidence = append(c.Evidence, evidence)
		sort.Strings(c.Evidence)
	}
}

/* ---- CertSpotter ---- */

var certspotterBase = "https://api.certspotter.com/v1/issuances"

type issuance struct {
	ID        string   `json:"id"`
	Names     []string `json:"dns_names"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
}

// certspotter, sertifika şeffaflık kayıtlarını ikinci bir kaynaktan okur.
// Anahtarsız kullanımda saatlik sınır düşüktür; 429 kota olarak bildirilir.
func certspotter(ctx context.Context, root string) ([]issuance, error) {
	var out []issuance
	after := ""
	for page := 0; page < 6; page++ {
		q := url.Values{"domain": {root}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
		if after != "" {
			q.Set("after", after)
		}
		body, status, err := fetch(ctx, certspotterBase+"?"+q.Encode(), 8<<20)
		if err != nil {
			return out, err
		}
		if status != 200 {
			return out, fmt.Errorf("certspotter HTTP %d", status)
		}
		var batch []issuance
		if err := json.Unmarshal(body, &batch); err != nil {
			return out, fmt.Errorf("certspotter yanıtı okunamadı")
		}
		if len(batch) == 0 {
			break
		}
		out = append(out, batch...)
		after = batch[len(batch)-1].ID
	}
	return out, nil
}

func runCertspotter(ctx context.Context, x *runCtx) (int, error) {
	now := time.Now().UTC()
	return x.perRoot(ctx, func(root string) (int, error) {
		list, err := certspotter(ctx, root)
		n := 0
		x.apply(func(p *Project) {
			for _, iss := range list {
				nb, _ := time.Parse(time.RFC3339, iss.NotBefore)
				na, _ := time.Parse(time.RFC3339, iss.NotAfter)
				owned := ""
				for _, raw := range iss.Names {
					if name := strings.TrimPrefix(cleanHost(raw), "*."); p.inScope(name) || contains(p.Roots, name) {
						owned = name
						break
					}
				}
				for _, raw := range iss.Names {
					name := cleanHost(raw)
					wild := strings.HasPrefix(name, "*.")
					base := strings.TrimPrefix(name, "*.")
					if !validHost(base) {
						continue
					}
					if !p.inScope(base) && !contains(p.Roots, base) {
						// Aynı sertifikada kapsam içi bir adla birlikte geçen yabancı ad.
						if owned != "" {
							p.candidate(base, "cert", owned, now)
						}
						continue
					}
					n++
					recordCert(p, Cert{Name: name, Wildcard: wild, Issuer: "certspotter", NotBefore: nb, NotAfter: na}, now, !x.first)
					if !wild {
						x.r.s.applyHost(p, name, "certspotter", now, !x.first)
					}
				}
			}
		})
		return n, err
	})
}

/* ---- Hedefe özel kelime öğrenme ---- */

var (
	digitRun = regexp.MustCompile(`\d+`)
	tailNum  = regexp.MustCompile(`^(.*?)(\d{1,3})$`)
)

// learnWords, bilinen hostların etiketlerinden hedefe özel kelimeler çıkarır.
// Dönen liste sıklığa göre sıralıdır. Örnek: "api-eu-1.dev.example.com" ->
// api-eu-1, dev, api, eu, api-eu, api-eu-2, api-eu-0 ...
func learnWords(hosts, roots []string) []string {
	freq := map[string]int{}
	add := func(w string, weight int) {
		if w != "" && len(w) <= 40 && validHost(w+".a.aa") {
			freq[w] += weight
		}
	}
	for _, h := range hosts {
		root := rootOf(h, roots)
		if root == "" || h == root {
			continue
		}
		for _, label := range strings.Split(strings.TrimSuffix(h, "."+root), ".") {
			add(label, 3)
			parts := strings.Split(label, "-")
			if len(parts) > 1 {
				for i, part := range parts {
					add(part, 1)
					if i > 0 {
						add(strings.Join(parts[:i], "-"), 1)
					}
				}
			}
			// Numaralı adların komşuları: api1 -> api, api2, api0; web-03 -> web-02, web-04.
			if m := tailNum.FindStringSubmatch(label); m != nil && m[1] != "" {
				num, _ := strconv.Atoi(m[2])
				add(strings.TrimRight(m[1], "-"), 2)
				for _, d := range []int{-1, 1, 2} {
					if v := num + d; v >= 0 {
						add(m[1]+fmt.Sprintf("%0*d", len(m[2]), v), 1)
					}
				}
			}
			// Ortadaki sayılar genelleştirilir: eu1-api -> eu2-api.
			if loc := digitRun.FindStringIndex(label); loc != nil && loc[1] < len(label) {
				num, _ := strconv.Atoi(label[loc[0]:loc[1]])
				for _, d := range []int{-1, 1} {
					if v := num + d; v >= 0 {
						add(label[:loc[0]]+fmt.Sprintf("%0*d", loc[1]-loc[0], v)+label[loc[1]:], 1)
					}
				}
			}
		}
	}
	out := make([]string, 0, len(freq))
	for w := range freq {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool {
		return freq[out[i]] > freq[out[j]] || (freq[out[i]] == freq[out[j]] && out[i] < out[j])
	})
	return out
}

// subZones, altında en az min host bulunan ara bölgeleri (dev.example.com gibi) sıklığa göre verir.
func subZones(hosts, roots []string, min, limit int) []string {
	count := map[string]int{}
	for _, h := range hosts {
		root := rootOf(h, roots)
		if i := strings.IndexByte(h, '.'); i > 0 && root != "" && h != root {
			if zone := h[i+1:]; zone != root && strings.HasSuffix(zone, "."+root) {
				count[zone]++
			}
		}
	}
	var zones []string
	for z, n := range count {
		if n >= min {
			zones = append(zones, z)
		}
	}
	sort.Slice(zones, func(i, j int) bool {
		return count[zones[i]] > count[zones[j]] || (count[zones[i]] == count[zones[j]] && zones[i] < zones[j])
	})
	if len(zones) > limit {
		zones = zones[:limit]
	}
	return zones
}

// plainZones, wildcard DNS yanıtı vermeyen bölgeleri süzer.
func plainZones(ctx context.Context, zones []string) []string {
	if len(zones) == 0 {
		return nil
	}
	probe := map[string]string{}
	names := make([]string, 0, len(zones))
	for _, z := range zones {
		b := make([]byte, 6)
		rand.Read(b)
		name := "kgf-" + hex.EncodeToString(b) + "." + z
		probe[name] = z
		names = append(names, name)
	}
	res, err := resolve(ctx, names)
	if err != nil {
		return nil // doğrulanamayan bölgede türetme yapılmaz
	}
	wild := map[string]bool{}
	for name := range res {
		wild[probe[name]] = true
	}
	var out []string
	for _, z := range zones {
		if !wild[z] {
			out = append(out, z)
		}
	}
	return out
}

const learnLimit = 150000

// runLearn, bulunan adlardan öğrenilen kelimeleri köklerde ve alt bölgelerde
// dener; ayrıca temel listenin başını alt bölgelerde çalıştırır (çok seviyeli deneme).
func runLearn(ctx context.Context, x *runCtx) (int, error) {
	roots := x.plainRoots(ctx)
	if len(roots) == 0 {
		return 0, skipError("wildcard")
	}
	hosts := x.hosts(nil)
	learned := learnWords(hosts, roots)
	if len(learned) == 0 {
		return 0, skipError("nohosts")
	}
	if len(learned) > 4000 {
		learned = learned[:4000]
	}
	zones := plainZones(ctx, subZones(hosts, roots, 2, 25))
	base := x.r.s.words("temel")
	if len(base) > 1000 {
		base = base[:1000]
	}
	seen := map[string]bool{}
	var cands []string
	push := func(name string) {
		if len(cands) < learnLimit && !seen[name] && validHost(name) {
			seen[name] = true
			cands = append(cands, name)
		}
	}
	for _, w := range learned {
		for _, r := range roots {
			push(w + "." + r)
		}
	}
	for _, z := range zones {
		for _, w := range learned {
			push(w + "." + z)
		}
		for _, w := range base {
			push(w + "." + z)
		}
	}
	return x.keepResolved(ctx, cands, "learn")
}

/* ---- DNS kayıt madenciliği ---- */

var nameInText = regexp.MustCompile(`[a-z0-9_][a-z0-9_-]*(?:\.[a-z0-9_][a-z0-9_-]*)+`)

// dnsRecords, hostların NS, MX, TXT ve CNAME kayıtlarını okur ve değerlerde
// geçen bütün alan adlarını döndürür (SPF include, MX hedefi, CNAME zinciri...).
func dnsRecords(ctx context.Context, hosts []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	args := []string{"-silent", "-json", "-omit-raw", "-duc", "-retry", "2", "-t", "50", "-rl", "300", "-ns", "-mx", "-txt", "-cname", "-resp"}
	if dnsResolver != "" {
		args = append(args, "-r", dnsResolver)
	}
	err := runTool(ctx, "dnsx", args, strings.Join(hosts, "\n")+"\n", func(b []byte) {
		var r struct {
			NS    []string
			MX    []string
			TXT   []string
			CNAME []string
		}
		if json.Unmarshal(b, &r) != nil {
			return
		}
		for _, group := range [][]string{r.NS, r.MX, r.TXT, r.CNAME} {
			for _, v := range group {
				for _, m := range nameInText.FindAllString(strings.ToLower(v), -1) {
					if h := cleanHost(m); validHost(h) && !seen[h] {
						seen[h] = true
						out = append(out, h)
					}
				}
			}
		}
	})
	return out, err
}

// neighborBlocks, canlı hostların IPv4 adreslerinin /24 bloklarını host sayısına göre verir.
func neighborBlocks(p *Project, limit int) []string {
	count := map[string]int{}
	for name, h := range p.Hosts {
		if !p.inScope(name) || !live(h) || h.DNS.Wildcard {
			continue
		}
		for _, raw := range h.DNS.A {
			if ip := net.ParseIP(raw).To4(); ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
				count[fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])]++
			}
		}
	}
	blocks := make([]string, 0, len(count))
	for b := range count {
		blocks = append(blocks, b)
	}
	sort.Slice(blocks, func(i, j int) bool {
		return count[blocks[i]] > count[blocks[j]] || (count[blocks[i]] == count[blocks[j]] && blocks[i] < blocks[j])
	})
	if len(blocks) > limit {
		blocks = blocks[:limit]
	}
	return blocks
}

// runMine, DNS kayıtlarında ve komşu adreslerin ters kayıtlarında geçen kapsam
// içi adları toplar. Sorgular genel çözücülere gider; hedefe istek gönderilmez.
func runMine(ctx context.Context, x *runCtx) (int, error) {
	hosts := x.hosts(live)
	for _, r := range x.roots {
		if !contains(hosts, r) {
			hosts = append(hosts, r)
		}
	}
	if len(hosts) > 3000 {
		hosts = hosts[:3000]
	}
	names, err := dnsRecords(ctx, hosts)
	var blocks []string
	x.r.s.mu.RLock()
	if p := x.r.s.project(x.pid); p != nil {
		blocks = neighborBlocks(p, 8)
	}
	x.r.s.mu.RUnlock()
	var ptr []string
	if len(blocks) > 0 && ctx.Err() == nil {
		var err2 error
		ptr, err2 = ptrNames(ctx, blocks, 2048)
		if err == nil {
			err = err2
		}
	}
	known := map[string]bool{}
	for _, h := range x.hosts(nil) {
		known[h] = true
	}
	var fresh []string
	n := 0
	for src, list := range map[string][]string{"dnsrec": names, "ptr": ptr} {
		var add []string
		for _, name := range list {
			if !known[name] {
				add = append(add, name)
			}
		}
		if k := x.addHosts(add, src); k > 0 {
			n += k
			fresh = append(fresh, add...)
		}
	}
	x.resolveNew(ctx, fresh)
	return n, err
}

// resolveNew, hattın ortasında bulunan adları hemen çözer ki sonraki adımlar görebilsin.
func (x *runCtx) resolveNew(ctx context.Context, names []string) {
	var scoped []string
	known := map[string]bool{}
	for _, h := range x.hosts(nil) {
		known[h] = true
	}
	for _, n := range names {
		if known[n] {
			scoped = append(scoped, n)
		}
	}
	if len(scoped) == 0 {
		return
	}
	found, _ := resolve(ctx, scoped)
	x.apply(func(p *Project) {
		for name, d := range found {
			if h := p.Hosts[name]; h != nil {
				h.DNS = d
			}
		}
	})
}

/* ---- Sahipsiz CNAME (takeover) tespiti ---- */

// takeoverServices: CNAME hedefi bu soneklerden birindeyse ve hedef artık
// çözülmüyorsa kaynak üçüncü tarafta yeniden oluşturulabilir. Liste yalnızca
// tespit içindir; panel hiçbir kaynağı talep etmez.
var takeoverServices = []struct{ Suffix, Service string }{
	{".github.io", "GitHub Pages"}, {".herokuapp.com", "Heroku"}, {".herokudns.com", "Heroku"}, {".s3.amazonaws.com", "Amazon S3"},
	{".s3-website", "Amazon S3"}, {".elasticbeanstalk.com", "AWS Elastic Beanstalk"}, {".cloudfront.net", "Amazon CloudFront"},
	{".azurewebsites.net", "Azure App Service"}, {".cloudapp.net", "Azure Cloud Services"}, {".cloudapp.azure.com", "Azure VM"},
	{".trafficmanager.net", "Azure Traffic Manager"}, {".blob.core.windows.net", "Azure Blob"}, {".azureedge.net", "Azure CDN"},
	{".azure-api.net", "Azure API Management"}, {".azurefd.net", "Azure Front Door"}, {".fastly.net", "Fastly"}, {".netlify.app", "Netlify"},
	{".netlify.com", "Netlify"}, {".vercel.app", "Vercel"}, {".surge.sh", "Surge"}, {".bitbucket.io", "Bitbucket"}, {".ghost.io", "Ghost"},
	{".myshopify.com", "Shopify"}, {".pantheonsite.io", "Pantheon"}, {".zendesk.com", "Zendesk"}, {".readme.io", "ReadMe"},
	{".helpscoutdocs.com", "Help Scout"}, {".wordpress.com", "WordPress.com"}, {".unbouncepages.com", "Unbounce"}, {".webflow.io", "Webflow"},
	{".fly.dev", "Fly.io"}, {".onrender.com", "Render"}, {".pages.dev", "Cloudflare Pages"}, {".firebaseapp.com", "Firebase"},
	{".web.app", "Firebase"}, {".strikinglydns.com", "Strikingly"}, {".cargocollective.com", "Cargo"}, {".statuspage.io", "Statuspage"},
	{".uservoice.com", "UserVoice"}, {".desk.com", "Desk"}, {".tumblr.com", "Tumblr"}, {".agilecrm.com", "Agile CRM"},
}

func takeoverService(target string) string {
	for _, s := range takeoverServices {
		if strings.HasSuffix(target, s.Suffix) || strings.Contains(target, s.Suffix+".") || strings.Contains(target, s.Suffix+"-") {
			return s.Service
		}
	}
	return ""
}

// runTakeover, CNAME'i bilinen bir servise giden ama hedefi çözülmeyen hostları
// bulgu olarak işaretler. Yalnızca DNS'e bakar.
func runTakeover(ctx context.Context, x *runCtx) (int, error) {
	type dangling struct{ host, target, service string }
	var cands []dangling
	x.r.s.mu.RLock()
	if p := x.r.s.project(x.pid); p != nil {
		for name, h := range p.Hosts {
			if !p.inScope(name) || h.DNS == nil || len(h.DNS.CNAME) == 0 {
				continue
			}
			target := cleanHost(h.DNS.CNAME[len(h.DNS.CNAME)-1])
			if svc := takeoverService(target); svc != "" && validHost(target) {
				cands = append(cands, dangling{name, target, svc})
			}
		}
	}
	x.r.s.mu.RUnlock()
	sort.Slice(cands, func(i, j int) bool { return cands[i].host < cands[j].host })
	var targets []string
	for _, c := range cands {
		if !contains(targets, c.target) {
			targets = append(targets, c.target)
		}
	}
	alive := map[string]*DNS{}
	var err error
	if len(targets) > 0 {
		alive, err = resolve(ctx, targets)
		if err != nil {
			return 0, err // çözümleme başarısızsa yanlış bulgu üretilmez
		}
	}
	now := time.Now().UTC()
	n := 0
	x.apply(func(p *Project) {
		old := map[string]*Finding{}
		kept := p.Findings[:0]
		for _, f := range p.Findings {
			if f.Rule == "takeover" {
				old[f.ID] = f
			} else {
				kept = append(kept, f)
			}
		}
		p.Findings = kept
		for _, c := range cands {
			if alive[c.target] != nil {
				continue
			}
			sum := sha1.Sum([]byte("takeover|" + c.host + "|" + c.target))
			id := hex.EncodeToString(sum[:8])
			f := old[id]
			if f == nil {
				f = &Finding{ID: id, Rule: "takeover", Severity: "high", Confidence: "medium", First: now,
					Masked: c.host + " → " + c.target + " (" + c.service + ")", Refs: []Ref{{File: c.host, Kind: "dns"}}}
				if !x.first {
					p.change("devralma", c.host, "", "", c.service, now)
				}
			}
			p.Findings = append(p.Findings, f)
			n++
		}
	})
	return n, nil
}

/* ---- Sanal host keşfi ---- */

type vhostTarget struct {
	scheme, ip, port string
}

type vhostSig struct {
	status int
	length int
	title  string
}

var titleTag = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// vhostProbe, ip:port adresine verilen Host başlığıyla tek bir GET gönderir.
func vhostProbe(ctx context.Context, client *http.Client, t vhostTarget, host string) (vhostSig, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", t.scheme+"://"+net.JoinHostPort(t.ip, t.port)+"/", nil)
	if err != nil {
		return vhostSig{}, err
	}
	req.Host = host
	req.Header.Set("User-Agent", "KageFinder/"+Version)
	res, err := client.Do(req)
	if err != nil {
		return vhostSig{}, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 96<<10))
	sig := vhostSig{status: res.StatusCode, length: len(body)}
	if m := titleTag.FindSubmatch(body); m != nil {
		sig.title = clip(strings.TrimSpace(string(m[1])), 80)
	}
	return sig, nil
}

func (a vhostSig) differs(b vhostSig) bool {
	if a.status != b.status || a.title != b.title {
		return true
	}
	d := a.length - b.length
	if d < 0 {
		d = -d
	}
	return d > 96 && d*100 > 15*max(a.length, b.length, 1)
}

const (
	vhostTargets = 15
	vhostNames   = 400
)

// runVHost, canlı servislerin IP adreslerine DNS'te çözülmeyen kapsam içi
// adları Host başlığı olarak gönderir ve rastgele bir adın yanıtından ayrışan
// adları kaydeder. Hedefe istek gönderir; proje başına açılır.
func runVHost(ctx context.Context, x *runCtx) (int, error) {
	var targets []vhostTarget
	var names []string
	resolved := map[string]bool{}
	x.r.s.mu.RLock()
	if p := x.r.s.project(x.pid); p != nil {
		seen := map[string]bool{}
		var addrs []string
		for addr := range p.Services {
			addrs = append(addrs, addr)
		}
		sort.Strings(addrs)
		for _, addr := range addrs {
			u, err := url.Parse(addr)
			if err != nil || p.excluded(addr) {
				continue
			}
			h := p.Hosts[u.Hostname()]
			if h == nil || !live(h) || len(h.DNS.A) == 0 {
				continue
			}
			port := u.Port()
			if port == "" {
				port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
			}
			t := vhostTarget{u.Scheme, h.DNS.A[0], port}
			if key := t.scheme + t.ip + ":" + t.port; !seen[key] && len(targets) < vhostTargets {
				seen[key] = true
				targets = append(targets, t)
			}
		}
		for name, h := range p.Hosts {
			if !p.inScope(name) {
				continue
			}
			if live(h) {
				resolved[name] = true // DNS'te zaten görünen adlar sanal host adayı değildir
			} else {
				names = append(names, name)
			}
		}
	}
	x.r.s.mu.RUnlock()
	if len(targets) == 0 {
		return 0, skipError("nolive")
	}
	sort.Strings(names)
	for _, w := range x.r.s.words("temel") {
		if len(names) >= vhostNames {
			break
		}
		for _, r := range x.roots {
			if name := w + "." + r; !resolved[name] && !contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if len(names) > vhostNames {
		names = names[:vhostNames]
	}
	client := &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type hit struct {
		name string
		t    vhostTarget
		sig  vhostSig
		base vhostSig
	}
	var hits []hit
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		tr := &http.Transport{DisableKeepAlives: false, MaxIdleConnsPerHost: 8,
			DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}
		client.Transport = tr
		// İki rastgele adın yanıtı taban çizgisidir; birbirinden ayrışıyorsa hedef
		// her isteğe farklı yanıt veriyordur ve karşılaştırma güvenilir olmaz.
		rnd := func() string {
			b := make([]byte, 6)
			rand.Read(b)
			return "kgf-" + hex.EncodeToString(b) + "." + x.roots[0]
		}
		probe := func(host string) (vhostSig, error) {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true, ServerName: host}
			return vhostProbe(ctx, client, t, host)
		}
		b1, err1 := probe(rnd())
		tr.CloseIdleConnections()
		b2, err2 := probe(rnd())
		tr.CloseIdleConnections()
		if err1 != nil || err2 != nil || b1.differs(b2) {
			continue
		}
		for _, name := range names {
			if ctx.Err() != nil {
				break
			}
			sig, err := probe(name)
			tr.CloseIdleConnections() // SNI ada bağlı olduğu için bağlantı yeniden kurulur
			if err != nil || sig.status == 421 || sig.status == 400 || sig.status >= 500 {
				continue
			}
			if sig.differs(b1) {
				hits = append(hits, hit{name, t, sig, b1})
			}
			select {
			case <-ctx.Done():
			case <-time.After(60 * time.Millisecond):
			}
		}
	}
	now := time.Now().UTC()
	n := 0
	x.apply(func(p *Project) {
		kept := p.Findings[:0]
		old := map[string]*Finding{}
		for _, f := range p.Findings {
			if f.Rule == "vhost" {
				old[f.ID] = f
			} else {
				kept = append(kept, f)
			}
		}
		p.Findings = kept
		for _, h := range hits {
			if !p.inScope(h.name) {
				continue
			}
			x.r.s.applyHost(p, h.name, "vhost", now, !x.first)
			where := h.t.scheme + "://" + net.JoinHostPort(h.t.ip, h.t.port)
			sum := sha1.Sum([]byte("vhost|" + h.name + "|" + where))
			id := hex.EncodeToString(sum[:8])
			f := old[id]
			if f == nil {
				f = &Finding{ID: id, Rule: "vhost", Severity: "low", Confidence: "medium", First: now, Refs: []Ref{{File: where, Kind: "vhost"}}}
			}
			f.Masked = fmt.Sprintf("%s @ %s → HTTP %d / %d", h.name, where, h.sig.status, h.base.status)
			p.Findings = append(p.Findings, f)
			n++
		}
	})
	return n, ctx.Err()
}
