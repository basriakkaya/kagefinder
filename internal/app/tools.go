package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	errQuota   = errors.New("kota")
	errMissing = errors.New("araç kurulu değil")
	rdapBase   = "https://rdap.org/domain/"
	crtBase    = "https://crt.sh/"
	webClient  = &http.Client{Timeout: 100 * time.Second}
)

// Araç bağımsız değişkenleri test edilen sürümlere göre yazıldı:
// subfinder 2.17.0, dnsx 1.3.1, httpx 1.13.0, WhatWeb 0.6.4.
type toolInfo struct {
	Name      string
	Kind      string
	Installed bool
	Version   string `json:",omitempty"`
}

var (
	toolOnce  sync.Once
	toolCache []toolInfo
	verRe     = regexp.MustCompile(`v?\d+\.\d+(\.\d+)?`)
)

func tools() []toolInfo {
	toolOnce.Do(func() {
		toolCache = []toolInfo{
			{Name: "subfinder", Kind: "araç"}, {Name: "dnsx", Kind: "araç"}, {Name: "httpx", Kind: "araç"},
			{Name: "whatweb", Kind: "araç"},
			{Name: "assetfinder", Kind: "araç"}, {Name: "findomain", Kind: "araç"}, {Name: "amass", Kind: "araç"}, {Name: "gau", Kind: "araç"}, {Name: "alterx", Kind: "araç"}, {Name: "tlsx", Kind: "araç"},
			{Name: "naabu", Kind: "araç"}, {Name: "katana", Kind: "araç"}, {Name: "asnmap", Kind: "araç"}, {Name: "github-subdomains", Kind: "araç"}, {Name: "puredns", Kind: "araç"}, {Name: "massdns", Kind: "araç"},
			{Name: "chromium", Kind: "araç"},
			{Name: "rdap", Kind: "ağ", Installed: true}, {Name: "crtsh", Kind: "ağ", Installed: true}, {Name: "certspotter", Kind: "ağ", Installed: true},
		}
		for i := range toolCache {
			t := &toolCache[i]
			if t.Kind != "araç" {
				continue
			}
			path, err := exec.LookPath(t.Name)
			if err != nil && t.Name == "chromium" {
				path, err = chromePath()
			}
			if err != nil {
				continue
			}
			t.Installed = true
			if t.Name == "assetfinder" || t.Name == "github-subdomains" || t.Name == "gau" || t.Name == "massdns" || t.Name == "puredns" {
				continue // sürüm bayrağı yok
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			flag := "-version"
			if t.Name == "whatweb" || t.Name == "chromium" || t.Name == "findomain" {
				flag = "--version"
			}
			out, _ := exec.CommandContext(ctx, path, flag).CombinedOutput()
			cancel()
			t.Version = strings.TrimPrefix(verRe.FindString(string(out)), "v")
		}
	})
	return toolCache
}

// runTool, aracı standart girdiden besleyip çıktısını satır satır işler.
// Hostlar hiçbir zaman komut satırı bağımsız değişkeni olarak geçirilmez.
func runTool(ctx context.Context, name string, args []string, stdin string, line func([]byte)) error {
	return runToolEnv(ctx, name, args, stdin, nil, line)
}

// runToolEnv, gizli anahtarları komut satırı yerine ortam değişkeniyle geçirir.
func runToolEnv(ctx context.Context, name string, args []string, stdin string, env []string, line func([]byte)) error {
	path, err := exec.LookPath(name)
	if err != nil {
		return errMissing
	}
	cmd := exec.CommandContext(ctx, path, args...)
	// Girdi yoksa boş bir boru yerine /dev/null bağlanır: bazı araçlar (puredns)
	// boru görünce bağımsız değişkenleri farklı yorumlar.
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.Dir = os.TempDir()
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.WaitDelay = 5 * time.Second
	var stderr tail
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	for sc.Scan() {
		if b := bytes.TrimSpace(sc.Bytes()); len(b) > 0 {
			line(b)
		}
	}
	io.Copy(io.Discard, out)
	err = cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("%s: %v %s", name, err, msg)
	}
	return nil
}

// tail, standart hata çıktısının yalnızca son kısmını saklar.
type tail struct{ buf []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 4096 {
		t.buf = t.buf[len(t.buf)-4096:]
	}
	return len(p), nil
}
func (t *tail) String() string { return string(t.buf) }

/* ---- subfinder ---- */

type foundHost struct {
	Name    string
	Sources []string
}

func subfinder(ctx context.Context, roots []string, deep bool, providerConfig string) ([]foundHost, error) {
	args := []string{"-silent", "-json", "-cs", "-timeout", "30", "-max-time", "4", "-duc"}
	if deep {
		args = append(args, "-all")
	}
	if providerConfig != "" {
		args = append(args, "-pc", providerConfig)
	}
	for _, r := range roots {
		args = append(args, "-d", r)
	}
	seen := map[string]map[string]bool{}
	err := runTool(ctx, "subfinder", args, "", func(b []byte) {
		var row struct {
			Host    string
			Source  string
			Sources []string
		}
		if json.Unmarshal(b, &row) != nil {
			return
		}
		h := cleanHost(row.Host)
		if !validHost(h) {
			return
		}
		if seen[h] == nil {
			seen[h] = map[string]bool{}
		}
		if row.Source != "" {
			seen[h][strings.ToLower(row.Source)] = true
		}
		for _, s := range row.Sources {
			seen[h][strings.ToLower(s)] = true
		}
	})
	out := make([]foundHost, 0, len(seen))
	for h, src := range seen {
		f := foundHost{Name: h}
		for s := range src {
			f.Sources = append(f.Sources, s)
		}
		sort.Strings(f.Sources)
		out = append(out, f)
	}
	return out, err
}

/* ---- dnsx ---- */

type dnsRow struct {
	Host   string
	A      []string
	AAAA   []string
	CNAME  []string
	Status string `json:"status_code"`
}

// dnsx iki geçişte çalışır: ilki kayıtları toplar, ikincisi kayıt dönmeyen
// hostların yanıt kodunu (NXDOMAIN, SERVFAIL...) ayırır. İkisinde de çıkmayan
// host "yanit-yok" sayılır.
func dnsx(ctx context.Context, hosts []string) (map[string]*DNS, error) {
	now := time.Now().UTC()
	out := make(map[string]*DNS, len(hosts))
	base := []string{"-silent", "-json", "-omit-raw", "-retry", "2", "-t", "50", "-rl", "200", "-duc"}
	if dnsResolver != "" {
		base = append(base, "-r", dnsResolver)
	}
	err := runTool(ctx, "dnsx", append(base, "-a", "-aaaa", "-cname", "-resp"), strings.Join(hosts, "\n")+"\n", func(b []byte) {
		var r dnsRow
		if json.Unmarshal(b, &r) != nil || r.Host == "" {
			return
		}
		d := &DNS{At: now, State: "cozuldu", A: r.A, AAAA: r.AAAA, CNAME: r.CNAME}
		if len(r.A)+len(r.AAAA) == 0 {
			d.State = "kayit-yok"
		}
		out[cleanHost(r.Host)] = d
	})
	if err != nil {
		return out, err
	}
	var rest []string
	for _, h := range hosts {
		if out[h] == nil {
			rest = append(rest, h)
		}
	}
	if len(rest) == 0 {
		return out, nil
	}
	err = runTool(ctx, "dnsx", append(base, "-rcode", "noerror,nxdomain,servfail,refused"), strings.Join(rest, "\n")+"\n", func(b []byte) {
		var r dnsRow
		if json.Unmarshal(b, &r) != nil || r.Host == "" {
			return
		}
		state := "hata"
		switch strings.ToUpper(r.Status) {
		case "NXDOMAIN":
			state = "nxdomain"
		case "NOERROR":
			state = "kayit-yok"
		}
		out[cleanHost(r.Host)] = &DNS{At: now, State: state}
	})
	for _, h := range rest {
		if out[h] == nil {
			out[h] = &DNS{At: now, State: "yanit-yok"}
		}
	}
	return out, err
}

var dnsResolver string // testlerde yerel çözücü için

/* ---- httpx ---- */

var portList = regexp.MustCompile(`^\d{1,5}(,\d{1,5}){0,15}$`)

// httpxPorts, "80,443,8443" girdisini httpx biçimine çevirir: 80 yalnız HTTP,
// 443 yalnız HTTPS, diğer portlar iki protokolle denenir.
func httpxPorts(ports string) string {
	var out []string
	for _, p := range strings.Split(ports, ",") {
		switch p {
		case "80":
			out = append(out, "http:80")
		case "443":
			out = append(out, "https:443")
		default:
			out = append(out, "http:"+p, "https:"+p)
		}
	}
	return strings.Join(out, ",")
}

// httpx: targets "host" veya "host:port" satırlarıdır. ports boşsa yalnız verilen
// hedefler denenir. shotDir doluysa sistemdeki Chromium ile ekran görüntüsü alınır.
func httpx(ctx context.Context, hosts []string, ports string, shotDir string) ([]Service, error) {
	now := time.Now().UTC()
	args := []string{"-silent", "-json", "-no-color", "-status-code", "-title", "-web-server", "-location",
		"-tech-detect", "-cdn", "-irh", "-timeout", "8", "-retries", "1", "-rate-limit", "40", "-threads", "25", "-disable-update-check"}
	if ports != "" {
		args = append(args, "-ports", httpxPorts(ports))
	}
	if shotDir != "" {
		args = append(args, "-screenshot", "-system-chrome", "-esb", "-ehb", "-no-screenshot-full-page", "-st", "15", "-srd", shotDir)
	}
	if dnsResolver != "" {
		args = append(args, "-resolvers", dnsResolver)
	}
	var out []Service
	err := runTool(ctx, "httpx", args, strings.Join(hosts, "\n")+"\n", func(b []byte) {
		var r struct {
			URL      string
			Status   int `json:"status_code"`
			Title    string
			Server   string `json:"webserver"`
			Location string
			Tech     []string
			CDN      string `json:"cdn_name"`
			Shot     string `json:"screenshot_path"`
			Header   map[string]any
			Failed   bool
		}
		if json.Unmarshal(b, &r) != nil || r.Failed || r.Status < 100 || r.Status > 599 {
			return
		}
		key, _, ok := serviceKey(r.URL)
		if !ok {
			return
		}
		s := Service{Address: key, Status: r.Status, First: now, Last: now, Title: clip(r.Title, 160), Server: clip(r.Server, 80), Location: clip(r.Location, 300), CDN: r.CDN, Shot: r.Shot}
		for _, t := range r.Tech {
			name, version, _ := strings.Cut(t, ":")
			s.Tech = append(s.Tech, Tech{Name: clip(name, 60), Version: clip(version, 30), Tool: "httpx", Evidence: key, At: now})
		}
		// CSP başlığı yalnızca okunur; içindeki adlara istek gönderilmez (httpx -csp-probe kullanılmaz).
		for _, key := range []string{"content_security_policy", "content_security_policy_report_only"} {
			if v, ok := r.Header[key].(string); ok {
				for _, name := range nameInText.FindAllString(strings.ToLower(v), 60) {
					if !contains(s.csp, name) {
						s.csp = append(s.csp, name)
					}
				}
			}
		}
		out = append(out, s)
	})
	return out, err
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
		for len(s) > 0 && s[len(s)-1]&0xC0 == 0x80 {
			s = s[:len(s)-1]
		}
		if len(s) > 0 && s[len(s)-1] >= 0xC0 {
			s = s[:len(s)-1]
		}
	}
	return s
}

/* ---- WhatWeb ---- */

// whatwebNoise, teknoloji olmayan WhatWeb eklentileridir.
var whatwebNoise = map[string]bool{"Title": true, "IP": true, "Country": true, "HTTPServer": true, "UncommonHeaders": true, "Cookies": true,
	"HttpOnly": true, "RedirectLocation": true, "Script": true, "Email": true, "HTML5": true, "PasswordField": true, "Frame": true,
	"Strict-Transport-Security": true, "X-Frame-Options": true, "X-XSS-Protection": true, "X-UA-Compatible": true, "Meta-Author": true,
	"MetaGenerator": true, "Open-Graph-Protocol": true, "Content-Language": true, "Via-Proxy": true, "Access-Control-Allow-Methods": true,
	"X-Powered-By": true, "PoweredBy": true, "Meta-Refresh-Redirect": true, "Object": true, "probably": true, "All-in-one-SEO-Pack": false}

func whatweb(ctx context.Context, urls []string) (map[string][]Tech, error) {
	now := time.Now().UTC()
	out := map[string][]Tech{}
	args := []string{"--no-errors", "--quiet", "--aggression=1", "--color=never", "--max-threads=10", "--open-timeout=8", "--read-timeout=12",
		"--follow-redirect=never", "--log-json=/dev/stdout", "--input-file=/dev/stdin"}
	err := runTool(ctx, "whatweb", args, strings.Join(urls, "\n")+"\n", func(b []byte) {
		b = bytes.TrimSuffix(bytes.TrimSpace(b), []byte(","))
		if len(b) < 2 || b[0] != '{' {
			return
		}
		var r struct {
			Target  string
			Plugins map[string]struct {
				Version []any
				String  []any
			}
		}
		if json.Unmarshal(b, &r) != nil {
			return
		}
		key, _, ok := serviceKey(r.Target)
		if !ok {
			return
		}
		list := []Tech{}
		for name, p := range r.Plugins {
			if whatwebNoise[name] {
				continue
			}
			t := Tech{Name: clip(name, 60), Tool: "WhatWeb", Evidence: key, At: now}
			if len(p.Version) > 0 {
				t.Version = clip(fmt.Sprint(p.Version[0]), 30)
			}
			list = append(list, t)
		}
		out[key] = list
	})
	return out, err
}

/* ---- RDAP ve sertifika kayıtları ---- */

// fetch, sınırlı sayıda yeniden deneme yapar; 429 yanıtında bildirilen bekleme
// süresi kısaysa bekler, uzunsa kota hatası döndürür.
func fetch(ctx context.Context, target string, limit int64) ([]byte, int, error) {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			case <-time.After(time.Duration(attempt*3) * time.Second):
			}
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", target, nil)
		req.Header.Set("Accept", "application/rdap+json, application/json")
		req.Header.Set("User-Agent", "KageFinder")
		res, err := webClient.Do(req)
		if err != nil {
			last = err
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			continue
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, limit))
		res.Body.Close()
		if res.StatusCode == 429 {
			wait, _ := strconv.Atoi(res.Header.Get("Retry-After"))
			if wait > 0 && wait <= 20 && attempt < 2 {
				select {
				case <-ctx.Done():
					return nil, 0, ctx.Err()
				case <-time.After(time.Duration(wait) * time.Second):
				}
				last = errQuota
				continue
			}
			return nil, 429, errQuota
		}
		if res.StatusCode >= 500 {
			last = fmt.Errorf("HTTP %d", res.StatusCode)
			continue
		}
		return body, res.StatusCode, err
	}
	return nil, 0, last
}

// rdapLookup, kayıtlı alan adını bulmak için soldaki etiketleri sırayla atar.
func rdapLookup(ctx context.Context, root string) (*RDAP, error) {
	labels := strings.Split(root, ".")
	for i := 0; i < len(labels)-1 && i < 4; i++ {
		domain := strings.Join(labels[i:], ".")
		body, code, err := fetch(ctx, rdapBase+url.PathEscape(domain), 2<<20)
		if err != nil {
			return nil, err
		}
		if code == 404 {
			continue
		}
		if code != 200 {
			return nil, fmt.Errorf("RDAP HTTP %d", code)
		}
		var doc struct {
			LdhName string
			Status  []string
			Events  []struct {
				EventAction string
				EventDate   time.Time
			}
			Entities []struct {
				Roles      []string
				VcardArray []any
			}
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("RDAP: invalid JSON")
		}
		r := &RDAP{At: time.Now().UTC(), Query: root, Domain: strings.ToLower(doc.LdhName), Status: doc.Status}
		if r.Domain == "" {
			r.Domain = domain
		}
		for _, e := range doc.Events {
			switch e.EventAction {
			case "registration":
				r.Registered = e.EventDate.UTC()
			case "expiration":
				r.Expires = e.EventDate.UTC()
			case "last changed":
				r.Updated = e.EventDate.UTC()
			}
		}
		for _, e := range doc.Entities {
			if contains(e.Roles, "registrar") && len(e.VcardArray) == 2 {
				if props, ok := e.VcardArray[1].([]any); ok {
					for _, p := range props {
						if f, ok := p.([]any); ok && len(f) == 4 && f[0] == "fn" {
							r.Registrar = clip(fmt.Sprint(f[3]), 120)
						}
					}
				}
			}
		}
		return r, nil
	}
	return nil, fmt.Errorf("RDAP: no record")
}

func crtsh(ctx context.Context, root string) ([]Cert, error) {
	body, code, err := fetch(ctx, crtBase+"?output=json&q="+url.QueryEscape("%."+root), 64<<20)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("crt.sh HTTP %d", code)
	}
	var rows []struct {
		Name      string `json:"name_value"`
		Issuer    string `json:"issuer_name"`
		NotBefore string `json:"not_before"`
		NotAfter  string `json:"not_after"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("crt.sh: invalid JSON")
	}
	best := map[string]Cert{}
	for _, row := range rows {
		nb, _ := time.Parse("2006-01-02T15:04:05", row.NotBefore)
		na, _ := time.Parse("2006-01-02T15:04:05", row.NotAfter)
		for _, name := range strings.Split(row.Name, "\n") {
			name = cleanHost(name)
			c := Cert{Name: name, Issuer: clip(issuerName(row.Issuer), 80), NotBefore: nb.UTC(), NotAfter: na.UTC()}
			if strings.HasPrefix(name, "*.") {
				c.Wildcard = true
				if !validHost(name[2:]) {
					continue
				}
			} else if !validHost(name) {
				continue
			}
			if old, ok := best[name]; !ok || c.NotBefore.After(old.NotBefore) {
				best[name] = c
			}
		}
	}
	out := make([]Cert, 0, len(best))
	for _, c := range best {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func issuerName(dn string) string {
	for _, part := range strings.Split(dn, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "O=") {
			return strings.Trim(part[2:], `"`)
		}
	}
	return dn
}
