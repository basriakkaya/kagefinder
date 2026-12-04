package app

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Bu dosya, keşif hattına sonradan eklenen araçların sarmalayıcılarını tutar.
// Bağımsız değişkenler şu sürümlerle denendi: alterx 0.x, tlsx 1.5.1, naabu 2.8.0,
// katana 1.x, gau 2.x, assetfinder, asnmap 1.2.0, github-subdomains.

//go:embed wordlist.txt
var builtinWords string

func chromePath() (string, error) {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", errMissing
}

func lines(ctx context.Context, tool string, args []string, stdin string, env []string, each func(string)) error {
	return runToolEnv(ctx, tool, args, stdin, env, func(b []byte) { each(string(b)) })
}

func assetfinder(ctx context.Context, root string) ([]string, error) {
	var out []string
	err := lines(ctx, "assetfinder", []string{"--subs-only", root}, "", nil, func(l string) {
		if h := cleanHost(l); validHost(h) {
			out = append(out, h)
		}
	})
	return out, err
}

// findomain, sertifika kayıtları ve pasif DNS servislerinden ad toplar.
// Hedefe istek göndermez; çözümleme sonraki adımda dnsx ile yapılır.
func findomain(ctx context.Context, root string) ([]string, error) {
	var out []string
	err := lines(ctx, "findomain", []string{"--target", root, "--quiet"}, "", nil, func(l string) {
		if h := cleanHost(l); validHost(h) {
			out = append(out, h)
		}
	})
	return out, err
}

var amassName = regexp.MustCompile(`(\S+) \(FQDN\)`)

// amass, pasif kipte çalışır. Çıktısı ilişki satırlarıdır
// ("ad (FQDN) --> a_record --> ip (IPAddress)"); yalnızca FQDN düğümleri alınır.
// Çalışma dosyaları geçici dizinde tutulur ve adım bitince silinir.
func amass(ctx context.Context, root string, minutes int) ([]string, error) {
	dir, err := os.MkdirTemp("", "amass-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	seen := map[string]bool{}
	var out []string
	args := []string{"enum", "-passive", "-d", root, "-dir", dir, "-timeout", strconv.Itoa(minutes), "-nocolor"}
	err = lines(ctx, "amass", args, "", nil, func(l string) {
		for _, m := range amassName.FindAllStringSubmatch(l, -1) {
			if h := cleanHost(m[1]); validHost(h) && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	})
	return out, err
}

// puredns, kelime dosyasını massdns ile çok hızlı çözer ve wildcard yanıtlarını
// ayıklar. Açık çözücü listesi imajdan gelir; yoksa güvenilir çözücülerle
// yavaş ama doğru çalışır. Hedefe değil, DNS çözücülerine yoğun sorgu gider.
func puredns(ctx context.Context, wordFile, root string) ([]string, error) {
	if _, err := exec.LookPath("massdns"); err != nil {
		return nil, errMissing
	}
	args := []string{"bruteforce", wordFile, root, "--quiet", "--rate-limit", "3000", "--rate-limit-trusted", "300", "--wildcard-batch", "500000"}
	if dnsResolver != "" {
		// Yerel çözücü tanımlıysa (test ve kapalı ağ kurulumları) yalnızca o kullanılır.
		dir, err := os.MkdirTemp("", "kf-res-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		file := filepath.Join(dir, "resolvers.txt")
		if err := os.WriteFile(file, []byte(dnsResolver+"\n"), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--resolvers", file, "--resolvers-trusted", file)
	} else if _, err := os.Stat(wordlistDirs.resolvers); err == nil {
		args = append(args, "--resolvers", wordlistDirs.resolvers)
	} else {
		dir, err := os.MkdirTemp("", "kf-res-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		file := filepath.Join(dir, "resolvers.txt")
		if err := os.WriteFile(file, []byte("8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n"), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--resolvers", file, "--rate-limit", "400")
	}
	var out []string
	err := lines(ctx, "puredns", args, "", nil, func(l string) {
		if h := cleanHost(l); validHost(h) {
			out = append(out, h)
		}
	})
	return out, err
}

func githubSubdomains(ctx context.Context, root, token string) ([]string, error) {
	var out []string
	err := lines(ctx, "github-subdomains", []string{"-d", root, "-raw", "-q", "-k", "-o", os.DevNull, "-t", token}, "", nil, func(l string) {
		if h := cleanHost(l); validHost(h) {
			out = append(out, h)
		}
	})
	return out, err
}

// staticExt, API ağacına alınmayan durağan dosya uzantılarıdır.
var staticExt = "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,otf,mp4,mp3,webp,avif,pdf,zip,gz,map"

// gau, arşiv kaynaklarından bilinen URL'leri okur. Hedefe istek göndermez.
func gau(ctx context.Context, root string) ([]string, error) {
	var out []string
	err := lines(ctx, "gau", []string{"--subs", "--threads", "4", "--timeout", "30", "--retries", "2", "--blacklist", staticExt, root}, "", nil, func(l string) {
		if len(out) < 60000 && strings.HasPrefix(l, "http") {
			out = append(out, l)
		}
	})
	return out, err
}

func alterx(ctx context.Context, hosts []string, limit int) ([]string, error) {
	var out []string
	err := lines(ctx, "alterx", []string{"-silent", "-duc", "-enrich", "-limit", strconv.Itoa(limit)}, strings.Join(hosts, "\n")+"\n", nil, func(l string) {
		if h := cleanHost(l); validHost(h) {
			out = append(out, h)
		}
	})
	return out, err
}

// resolve, yalnızca adres kaydı dönen adları toplar. Kaba kuvvet ve permütasyon
// adayları için kullanılır; çözülmeyen adaylar envantere yazılmaz.
func resolve(ctx context.Context, names []string) (map[string]*DNS, error) {
	now := time.Now().UTC()
	out := map[string]*DNS{}
	args := []string{"-silent", "-json", "-omit-raw", "-retry", "2", "-t", "100", "-rl", "800", "-duc", "-a", "-aaaa", "-cname", "-resp"}
	if dnsResolver != "" {
		args = append(args, "-r", dnsResolver)
	}
	err := runTool(ctx, "dnsx", args, strings.Join(names, "\n")+"\n", func(b []byte) {
		var r dnsRow
		if json.Unmarshal(b, &r) == nil && r.Host != "" && len(r.A)+len(r.AAAA) > 0 {
			out[cleanHost(r.Host)] = &DNS{At: now, State: "cozuldu", A: r.A, AAAA: r.AAAA, CNAME: r.CNAME}
		}
	})
	return out, err
}

type openPort struct {
	Host string
	Port int
}

// naabu, yalnızca TCP bağlantı taraması yapar; ham soket yetkisi gerektirmez.
func naabu(ctx context.Context, hosts []string, ports string) ([]openPort, error) {
	args := []string{"-silent", "-json", "-duc", "-scan-type", "c", "-rate", "300", "-c", "25", "-retries", "1", "-timeout", "1500", "-exclude-cdn"}
	switch ports {
	case "top100":
		args = append(args, "-top-ports", "100")
	case "top1000":
		args = append(args, "-top-ports", "1000")
	default:
		args = append(args, "-p", ports)
	}
	if dnsResolver != "" {
		args = append(args, "-r", dnsResolver)
	}
	var out []openPort
	err := runTool(ctx, "naabu", args, strings.Join(hosts, "\n")+"\n", func(b []byte) {
		var r struct {
			Host string
			IP   string
			Port int
		}
		if json.Unmarshal(b, &r) != nil || r.Port < 1 {
			return
		}
		if r.Host == "" {
			r.Host = r.IP
		}
		out = append(out, openPort{cleanHost(r.Host), r.Port})
	})
	return out, err
}

// tlsx, canlı TLS servislerinin sertifikasındaki adları okur.
func tlsx(ctx context.Context, targets []string) (map[string][]string, error) {
	out := map[string][]string{}
	args := []string{"-silent", "-json", "-duc", "-san", "-cn", "-c", "40", "-timeout", "6"}
	err := runTool(ctx, "tlsx", args, strings.Join(targets, "\n")+"\n", func(b []byte) {
		var r struct {
			Host string
			Port string
			CN   string   `json:"subject_cn"`
			AN   []string `json:"subject_an"`
		}
		if json.Unmarshal(b, &r) == nil && r.Host != "" {
			out[net.JoinHostPort(r.Host, r.Port)] = append(r.AN, r.CN)
		}
	})
	return out, err
}

type crawled struct{ Method, URL string }

// katana, canlı servisleri sınırlı derinlikte gezer; yalnızca bağlantıları
// izler, form göndermez ve kök alan adının dışına çıkmaz.
func katana(ctx context.Context, urls []string) ([]crawled, error) {
	var out []crawled
	args := []string{"-silent", "-jsonl", "-duc", "-or", "-ob", "-d", "3", "-jc", "-iqp", "-fs", "rdn", "-rl", "15", "-c", "5", "-ct", "8m", "-timeout", "8", "-kf", "robotstxt,sitemapxml", "-ef", staticExt}
	err := runTool(ctx, "katana", args, strings.Join(urls, "\n")+"\n", func(b []byte) {
		var r struct {
			Request struct{ Method, Endpoint string }
		}
		if json.Unmarshal(b, &r) == nil && r.Request.Endpoint != "" && len(out) < 40000 {
			out = append(out, crawled{strings.ToUpper(r.Request.Method), r.Request.Endpoint})
		}
	})
	return out, err
}

// asnmap, alan adının ait olduğu ağ bloklarını döndürür (PDCP anahtarı ister).
func asnmap(ctx context.Context, root, key string) ([]string, error) {
	var out []string
	err := runToolEnv(ctx, "asnmap", []string{"-silent", "-json", "-duc", "-d", root}, "", []string{"PDCP_API_KEY=" + key}, func(b []byte) {
		var r struct {
			Ranges []string `json:"as_range"`
		}
		if json.Unmarshal(b, &r) == nil {
			out = append(out, r.Ranges...)
		}
	})
	return out, err
}

// ptrNames, verilen IPv4 bloklarında ters DNS kaydı arar; en çok limit adres.
func ptrNames(ctx context.Context, cidrs []string, limit int) ([]string, error) {
	var ips []string
	for _, c := range cidrs {
		ip, network, err := net.ParseCIDR(c)
		if err != nil || ip.To4() == nil {
			continue
		}
		for cur := ip.Mask(network.Mask).To4(); network.Contains(cur) && len(ips) < limit; {
			ips = append(ips, cur.String())
			next := make(net.IP, 4)
			copy(next, cur)
			for i := 3; i >= 0; i-- {
				next[i]++
				if next[i] != 0 {
					break
				}
			}
			cur = next
		}
	}
	if len(ips) == 0 {
		return nil, nil
	}
	var out []string
	args := []string{"-silent", "-json", "-omit-raw", "-duc", "-ptr", "-resp", "-t", "100", "-rl", "500"}
	if dnsResolver != "" {
		args = append(args, "-r", dnsResolver)
	}
	err := runTool(ctx, "dnsx", args, strings.Join(ips, "\n")+"\n", func(b []byte) {
		var r struct{ PTR []string }
		if json.Unmarshal(b, &r) == nil {
			for _, n := range r.PTR {
				if h := cleanHost(n); validHost(h) {
					out = append(out, h)
				}
			}
		}
	})
	return out, err
}

// hostOf, bir URL'nin küçük harfli host adını döndürür.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// urlEndpoints, arşiv veya gezinme URL'lerini yol şablonlarına indirger:
// sorgu değerleri atılır, sayısal ve özet benzeri yol parçaları {id} olur.
func urlEndpoints(found []crawled, kind string, inScope func(string) bool, limit int) []Endpoint {
	seen := map[string]*Endpoint{}
	var order []string
	for _, c := range found {
		u, err := url.Parse(c.URL)
		if err != nil || u.Path == "" || u.Path == "/" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if !inScope(host) || strings.HasSuffix(u.Path, ".js") {
			continue
		}
		parts := strings.Split(u.Path, "/")
		for i, part := range parts {
			if idLike(part) {
				parts[i] = "{id}"
			}
		}
		path := strings.Join(parts, "/")
		if len(path) > 300 {
			continue
		}
		key := c.Method + " " + host + path
		e := seen[key]
		if e == nil {
			if len(seen) >= limit {
				continue
			}
			e = &Endpoint{Method: c.Method, Host: host, Path: path, Refs: []Ref{{File: fmt.Sprintf("%s://%s", u.Scheme, u.Host), Kind: kind}}}
			seen[key] = e
			order = append(order, key)
		}
		for name := range u.Query() {
			if len(e.Params) < 12 && !contains(e.Params, "?"+name) && len(name) < 40 {
				e.Params = append(e.Params, "?"+name)
			}
		}
	}
	sort.Strings(order)
	out := make([]Endpoint, 0, len(order))
	for _, k := range order {
		sort.Strings(seen[k].Params)
		out = append(out, *seen[k])
	}
	return out
}

func idLike(part string) bool {
	if len(part) == 0 {
		return false
	}
	digits, hexs := 0, 0
	for _, c := range part {
		if c >= '0' && c <= '9' {
			digits++
			hexs++
		} else if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-' {
			hexs++
		}
	}
	return digits == len(part) || (len(part) >= 16 && hexs == len(part) && digits > 0)
}
