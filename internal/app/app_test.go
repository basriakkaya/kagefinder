package app

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kagefinder/web"
)

const header = "observed_at,url,status\n"

func TestInventory(t *testing.T) {
	rows, err := inventory(strings.NewReader(header + "2026-12-02T00:00:00Z,https://A.test:443,403\n2026-12-01T00:00:00Z,https://a.test,200\n2026-12-01T00:00:00Z,http://a.test,301\n"))
	if err != nil || len(rows) != 2 || rows[1].Status != 403 || rows[1].First.Day() != 1 {
		t.Fatalf("envanter: %v %v", rows, err)
	}
	if _, err := inventory(strings.NewReader(header + "invalid\n")); err == nil {
		t.Fatal("eksik kayıt kabul edildi")
	}
}

func newStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := open(dir, filepath.Join(dir, "seed.csv"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestHistory(t *testing.T) {
	s := newStore(t)
	p := s.addProject("t", nil, nil, "", 0, Options{})
	load := func(csv string) {
		rows, err := inventory(strings.NewReader(header + csv))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			s.applyService(p, r, "csv", true)
		}
	}
	load("2026-12-01T00:00:00Z,https://a.test,200\n2026-12-03T00:00:00Z,https://a.test,200\n")
	for i := 0; i < 50; i++ { // aynı gözlem kaç kez gelirse gelsin geçmiş büyümez
		load("2026-12-02T00:00:00Z,https://a.test,403\n")
	}
	got := p.Services["https://a.test"]
	if len(p.Services) != 1 || got.Status != 200 || len(got.History) != 2 || got.History[0].To != 403 {
		t.Fatalf("ara gözlem: %+v", got)
	}
	load("2026-11-01T00:00:00Z,https://a.test,500\n") // eski gözlem son durumu geriye çevirmez
	if got.Status != 200 || got.First.Month() != 11 || len(got.History) != 3 {
		t.Fatalf("eski gözlem: %+v", got)
	}
}

func TestScope(t *testing.T) {
	p := &Project{Roots: []string{"example.test"}, Exclude: []string{"dev.example.test", "*.corp.example.test", "https://pay.example.test"}}
	for host, want := range map[string]bool{"example.test": true, "api.example.test": true, "dev.example.test": false, "x.corp.example.test": false,
		"corp.example.test": false, "evilexample.test": false, "example.test.evil.io": false, "-x.example.test": false, "pay.example.test": true} {
		if p.inScope(host) != want {
			t.Errorf("%s: kapsam %v bekleniyordu", host, want)
		}
	}
	if !p.excluded("https://pay.example.test") || p.excluded("http://pay.example.test") {
		t.Error("servis hariç tutma yanlış")
	}
}

func call(t *testing.T, h http.Handler, method, path, body string, want int) (map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("X-Kage-Panel", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
	}
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return out, strings.TrimSpace(w.Body.String())
}

func TestPanelLifecycle(t *testing.T) {
	dir := t.TempDir()
	legacy := `[{"Address":"https://old.test","Status":403,"First":"2026-12-01T00:00:00Z","Last":"2026-12-02T00:00:00Z"}]`
	os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(legacy), 0600)
	s, err := open(dir, filepath.Join(dir, "seed.csv"))
	if err != nil || len(s.Order) != 1 {
		t.Fatal("eski envanter taşınmadı", err)
	}
	id := s.Order[0]
	h := (&server{s: s, r: newRunner(s)}).routes()
	sample := header + "2026-12-03T00:00:00Z,https://old.test,200\n2026-12-01T00:00:00Z,https://example.test,403\n"
	call(t, h, "POST", "/api/project/_/import", sample, 200)
	call(t, h, "POST", "/api/project/_/import", sample, 200)
	if _, text := call(t, h, "POST", "/api/project/"+id+"/import", header+"2026-12-03T00:00:00Z,https://ok.test,200\ninvalid,x,1\n", 422); text != "CSV-422|3" {
		t.Fatalf("hata biçimi: %q", text)
	}
	p := s.project(id)
	if len(s.Order) != 1 || len(p.Services) != 2 || p.Services["https://old.test"].Status != 200 || len(p.Services["https://old.test"].History) != 1 {
		t.Fatalf("içe aktarma: %+v", p.Services)
	}
	req := httptest.NewRequest("POST", "/api/project/"+id+"/remove?kind=data", nil) // yabancı host
	req.Host = "evil.test"
	req.Header.Set("X-Kage-Panel", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 || len(p.Services) != 2 {
		t.Fatal("yabancı host kabul edildi")
	}
	if _, text := call(t, h, "POST", "/api/projects", `{"Name":"x","Roots":["http://kötü"]}`, 422); !strings.HasPrefix(text, "PRJ-422.root|") {
		t.Fatalf("doğrulama: %q", text)
	}
	// Ayarlar: gizli değerler kaydedilir ama arayüze açık dönmez.
	call(t, h, "POST", "/api/settings", `{"Keys":{"securitytrails":"abcdefghijklmnop"},"TelegramToken":"123456:SECRETTOKEN","TelegramChat":"42","Lang":"en"}`, 200)
	call(t, h, "POST", "/api/settings", `{"Discord":"https://evil.test/hook"}`, 422)
	_, meta := call(t, h, "GET", "/api/meta", "", 200)
	if strings.Contains(meta, "SECRETTOKEN") || strings.Contains(meta, "abcdefghijklmnop") || !strings.Contains(meta, `"Lang":"en"`) {
		t.Fatal("ayar görünümü gizli değer sızdırıyor veya kaydetmedi")
	}
	if pc, _ := os.ReadFile(s.Settings.providerConfig()); !strings.Contains(string(pc), "securitytrails:\n  - \"abcdefghijklmnop\"") {
		t.Fatalf("sağlayıcı dosyası: %q", pc)
	}
	call(t, h, "POST", "/api/project/"+id+"/remove?kind=service&target=https://example.test", "", 200)
	s2, err := open(dir, filepath.Join(dir, "seed.csv"))
	if err != nil || len(s2.project(id).Services) != 1 || s2.Settings.TelegramChat != "42" {
		t.Fatal("kalıcılık", err)
	}
	h2 := (&server{s: s2, r: newRunner(s2)}).routes()
	call(t, h2, "POST", "/api/project/"+id+"/remove?kind=project", "", 200)
	if s3, err := open(dir, filepath.Join(dir, "seed.csv")); err != nil || len(s3.Order) != 0 {
		t.Fatal("silinen veri geri geldi", err)
	}
}

// stubs, gerçek araçlardan kaydedilmiş çıktı biçimlerini üreten sahte araçlar kurar.
func stubs(t *testing.T, broken string) string {
	t.Helper()
	dir := t.TempDir()
	scripts := map[string]string{
		"subfinder": `echo '{"host":"api.example.test","input":"example.test","sources":["crtsh","alienvault"]}'
echo '{"host":"dev.example.test","input":"example.test","source":"crtsh"}'
echo '{"host":"gone.example.test","input":"example.test","source":"crtsh"}'
echo '{"host":"other.evil.test","input":"example.test","source":"crtsh"}'`,
		"assetfinder": `echo asset.example.test; echo api.example.test; echo not.in.scope.test`,
		"findomain":   `echo fd.example.test; echo api.example.test; echo fd.evil.test`,
		"amass": `echo "am.example.test (FQDN) --> a_record --> 10.0.0.9 (IPAddress)"
echo "13335 (ASN) --> announces --> 10.0.0.0/8 (Netblock)"
echo "am.evil.test (FQDN) --> cname_record --> api.example.test (FQDN)"`,
		"gau":    `echo 'https://arch.example.test/api/v1/orders/123456?ref=a'; echo 'https://arch.example.test/api/v1/orders/987?ref=b&page=2'; echo 'https://cdn.evil.test/x'`,
		"alterx": `cat >/dev/null; echo api-dev.example.test; echo api-zzz.example.test; echo x.evil.test`,
		"dnsx": `in=$(cat)
case "$*" in *-resp*) for h in $in; do case "$h" in
api.example.test) echo '{"host":"api.example.test","a":["10.0.0.1"],"cname":["edge.example.test"],"status_code":"NOERROR"}';;
example.test) echo '{"host":"example.test","aaaa":["fd00::1"],"status_code":"NOERROR"}';;
api-dev.example.test|admin.example.test|tls-only.example.test) echo "{\"host\":\"$h\",\"a\":[\"10.0.0.9\"],\"status_code\":\"NOERROR\"}";;
esac; done ;;
*) for h in $in; do case "$h" in gone.*) echo "{\"host\":\"$h\",\"status_code\":\"NXDOMAIN\"}";; esac; done ;; esac`,
		"naabu": `cat >/dev/null; echo '{"host":"api.example.test","ip":"10.0.0.1","port":8443,"protocol":"tcp"}'; echo '{"host":"api.example.test","ip":"10.0.0.1","port":443}'`,
		"httpx": `in=$(cat)
case "$in" in *:8443*) echo '{"url":"https://api.example.test:8443","title":"Jenkins Login","tech":["Jenkins"],"status_code":200,"failed":false}';;
*) echo '{"url":"https://api.example.test:443","input":"api.example.test","title":"API","webserver":"nginx","tech":["Nginx:1.24.0","jQuery"],"status_code":403,"failed":false}'
echo '{"url":"http://api.example.test:80","location":"https://api.example.test/","status_code":301,"failed":false}'
echo '{"url":"https://dev.example.test","status_code":200,"failed":false}';; esac`,
		"tlsx": `cat >/dev/null; echo '{"host":"api.example.test","port":"443","subject_cn":"api.example.test","subject_an":["tls-only.example.test","*.example.test","other.evil.test"]}'`,
		"katana": `cat >/dev/null; echo '{"request":{"method":"GET","endpoint":"https://api.example.test:8443/job/build/42?token=x"}}'
echo '{"request":{"method":"GET","endpoint":"https://crawl.example.test/"}}'; echo '{"request":{"method":"GET","endpoint":"https://x.evil.test/a/b"}}'`,
		"whatweb": `cat >/dev/null; echo '['
echo '{"target":"https://api.example.test","http_status":403,"plugins":{"HTTPServer":{"string":["nginx"]},"PHP":{"version":["8.2.1,"]},"Title":{"string":["API"]}}}'
echo ','; echo ']'`,
	}
	for name, body := range scripts {
		if name == broken {
			body = "echo 'connection refused' >&2; exit 2"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return dir
}

func TestPipeline(t *testing.T) {
	quota := false
	var mu sync.Mutex
	var sent []string
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/sendMessage"):
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			sent = append(sent, string(body))
			mu.Unlock()
		case strings.HasPrefix(r.URL.Path, "/rdap/"):
			if r.URL.Path != "/rdap/example.test" {
				w.WriteHeader(404)
				return
			}
			w.Write([]byte(`{"ldhName":"EXAMPLE.TEST","events":[{"eventAction":"registration","eventDate":"2019-05-01T00:00:00Z"}],
			"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Örnek Kayıt A.Ş."]]]}]}`))
		case strings.HasPrefix(r.URL.Path, "/cs"):
			if r.URL.Query().Get("after") != "" {
				w.Write([]byte(`[]`))
				return
			}
			w.Write([]byte(`[{"id":"7","dns_names":["spot.example.test","*.example.test","partner-corp.test","cdn.cloudflare.com"],"not_before":"2026-11-01T00:00:00Z","not_after":"2027-01-30T00:00:00Z"},
			{"id":"8","dns_names":["unrelated.test"],"not_before":"2026-11-01T00:00:00Z","not_after":"2027-01-30T00:00:00Z"}]`))
		case quota:
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(429)
		default:
			w.Write([]byte(`[{"issuer_name":"C=US, O=Let's Encrypt, CN=R3","name_value":"*.example.test\ncert.example.test","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"}]`))
		}
	}))
	defer web.Close()
	rdapBase, crtBase, telegramBase, certspotterBase = web.URL+"/rdap/", web.URL+"/crt/", web.URL, web.URL+"/cs"

	bin := stubs(t, "")
	s := newStore(t)
	s.Settings.TelegramToken, s.Settings.TelegramChat, s.Settings.Lang = "1:x", "7", "tr"
	r := newRunner(s)
	opt := defaultOptions()
	opt.PortScan, opt.Shots, opt.Amass = "top100", false, true
	s.mu.Lock()
	p := s.addProject("Örnek", []string{"example.test"}, []string{"dev.example.test"}, "80,443", 0, opt)
	job, fresh := r.enqueue(p, nil, "elle")
	again, second := r.enqueue(p, nil, "elle")
	s.mu.Unlock()
	if !fresh || second || again != job {
		t.Fatal("aynı proje için ikinci iş açıldı")
	}
	r.execute(r.next())
	states := map[string]string{}
	for _, st := range job.Steps {
		states[st.Source] = st.State + ":" + st.Error
	}
	if job.State != "tamamlandi" || states["github"] != "" || states["asn"] != "" || states["recursive"] != "atlandi:nozones" || states["brute"] != "tamam:" {
		t.Fatalf("iş durumu %s: %v", job.State, states)
	}
	// Kapsam dışı ve hariç tutulanlar eklenmez; wildcard sertifikadan host türetilmez;
	// türetilmiş adaylardan yalnızca çözülenler kalır.
	for host, want := range map[string]bool{"api.example.test": true, "gone.example.test": true, "cert.example.test": true, "example.test": true, "asset.example.test": true,
		"fd.example.test": true, "am.example.test": true, "spot.example.test": true, "partner-corp.test": false, "fd.evil.test": false, "am.evil.test": false,
		"arch.example.test": true, "api-dev.example.test": true, "admin.example.test": true, "tls-only.example.test": true, "crawl.example.test": true,
		"api-zzz.example.test": false, "dev.example.test": false, "other.evil.test": false, "x.evil.test": false, "*.example.test": false, "not.in.scope.test": false} {
		if (p.Hosts[host] != nil) != want {
			t.Errorf("host %s: varlık %v bekleniyordu", host, want)
		}
	}
	if c := p.Certs["*.example.test"]; c == nil || !c.Wildcard {
		t.Errorf("wildcard sertifika adı kaydedilmedi")
	}
	api := p.Hosts["api.example.test"]
	if _, ok := api.Sources["subfinder:alienvault"]; !ok || api.Sources["assetfinder"].First.IsZero() || api.DNS.State != "cozuldu" || len(api.Ports) != 2 {
		t.Errorf("api host: %+v %+v %v", api.Sources, api.DNS, api.Ports)
	}
	if p.Hosts["gone.example.test"].DNS.State != "nxdomain" || p.Hosts["cert.example.test"].DNS.State != "yanit-yok" || p.Hosts["admin.example.test"].Sources["brute"].First.IsZero() {
		t.Errorf("dns durumları ayrılmadı")
	}
	// 403 korunur, HTTP/HTTPS ayrıdır, port taramasındaki ek port ayrıca gözlenir.
	https, alt := p.Services["https://api.example.test"], p.Services["https://api.example.test:8443"]
	if len(p.Services) != 3 || https == nil || https.Status != 403 || alt == nil || p.Services["http://api.example.test"].Status != 301 {
		t.Fatalf("servisler: %+v", p.Services)
	}
	n, why := score(alt, api, time.Now())
	if n < 50 || !contains(why, "port") || !contains(why, "login") || !contains(why, "tech") || !contains(why, "new") {
		t.Errorf("öncelik puanı: %d %v", n, why)
	}
	eps := map[string]*Endpoint{}
	for _, e := range p.Endpoints {
		eps[e.Method+" "+e.Host+e.Path] = e
	}
	if e := eps[" arch.example.test/api/v1/orders/{id}"]; e == nil || e.Refs[0].Kind != "arsiv" || len(e.Params) != 2 {
		t.Errorf("arşiv yolları: %v", eps)
	}
	if e := eps["GET api.example.test/job/build/{id}"]; e == nil || e.Refs[0].Kind != "tarama" {
		t.Errorf("gezinme yolları: %v", eps)
	}
	if len(sent) != 1 || !strings.Contains(sent[0], "İlk tarama") {
		t.Fatalf("ilk tarama bildirimi: %v", sent)
	}

	// İkinci tur: bir araç bozuk, bir kaynak kotada, bir servis 403 → 200.
	stubs(t, "tlsx")
	os.WriteFile(filepath.Join(strings.Split(os.Getenv("PATH"), ":")[0], "httpx"), []byte("#!/bin/sh\ncat >/dev/null\necho '{\"url\":\"https://api.example.test\",\"status_code\":200,\"failed\":false}'\n"), 0700)
	quota = true
	time.Sleep(10 * time.Millisecond)
	s.mu.Lock()
	job2, _ := r.enqueue(p, nil, "elle")
	s.mu.Unlock()
	r.execute(r.next())
	states = map[string]string{}
	for _, st := range job2.Steps {
		states[st.Source] = st.State + ":" + st.Error
	}
	if job2.State != "eksik" || states["tlsx"] != "hata:failed" || states["crtsh"] != "kota:quota" || states["subfinder"] != "tamam:" || len(p.Services) != 3 || p.Hosts["cert.example.test"] == nil {
		t.Fatalf("eksik iş: %s %v", job2.State, states)
	}
	if len(https.History) != 1 || https.History[0].To != 200 || p.Changes[0].Kind != "durum" || p.Changes[0].From != "403" {
		t.Fatalf("durum değişikliği: %+v %+v", https.History, p.Changes)
	}
	if n, why := score(https, api, time.Now()); !contains(why, "opened") {
		t.Errorf("açılan servis puanı: %d %v", n, why)
	}
	if len(sent) != 2 || !strings.Contains(sent[1], "403 → 200") || !strings.Contains(sent[1], "eksik") {
		t.Fatalf("değişiklik bildirimi: %v", sent)
	}
	codes := map[string]bool{}
	for _, e := range s.Events {
		codes[e.Code] = true
	}
	if !codes["SRC-429"] || !codes["SRC-500"] {
		t.Errorf("hata akışı: %+v", s.Events)
	}

	// İptal ve yeniden açılış
	os.WriteFile(filepath.Join(strings.Split(os.Getenv("PATH"), ":")[0], "subfinder"), []byte("#!/bin/sh\nexec sleep 30\n"), 0700)
	s.mu.Lock()
	job3, _ := r.enqueue(p, []string{"subfinder", "dnsx"}, "elle")
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { r.execute(r.next()); close(done) }()
	time.Sleep(300 * time.Millisecond)
	r.cancel(job3.ID)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("iptal edilen iş bitmedi")
	}
	if job3.State != "iptal" || job3.Steps[1].State != "iptal" || len(job3.Steps) != 2 {
		t.Fatalf("iptal: %+v", job3)
	}
	s.mu.Lock()
	job5, _ := r.enqueue(p, nil, "elle")
	job5.State = "calisiyor"
	s.meta = true
	s.commit()
	s.mu.Unlock()
	s2, err := open(s.dir, s.seed)
	if err != nil || s2.Jobs[len(s2.Jobs)-1].Error != "restart" || len(s2.project(p.ID).Services) != 3 || !s2.project(p.ID).Opt.Permute {
		t.Fatal("yeniden açılış", err)
	}
	_ = bin
}

func TestAnalyze(t *testing.T) {
	s := newStore(t)
	p := s.addProject("t", nil, nil, "", 0, Options{})
	secret := "AKIA" + "ABCDEFGHIJKLMNOP"
	js := "// fetch('/api/yorum')\nconst base = '/api/v2';\nasync function f(id, q) {\n" +
		"  await fetch(`/api/orders/${id}`);\n" +
		"  await fetch('/api/orders', {method: 'POST', body: x});\n" +
		"  axios.delete(base + '/users/' + user.id + '?force=1');\n" +
		"  $.ajax({type: 'PUT', url: '/api/profile'});\n" +
		"  const r = /\\/api\\/regex/.test(q); map.get('key');\n" +
		"  fetch(`/api/items/${compute(a, b)}/detail`);\n" +
		"  const key = \"" + secret + "\"; const s = '/v1/health';\n}\n"
	res, err := s.analyze(p, "app.js", []byte(js))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*Endpoint{}
	for _, e := range p.Endpoints {
		got[e.Method+" "+e.Path] = e
	}
	for _, want := range []string{"GET /api/orders/{id}", "POST /api/orders", "DELETE {base}/users/{id}", "PUT /api/profile", "GET /api/items/{dinamik}/detail", " /v1/health", " /api/v2"} {
		if got[want] == nil {
			t.Errorf("eksik yol %q", want)
		}
	}
	if e := got["GET /api/orders/{id}"]; len(got) != 7 || e == nil || e.Refs[0].Line != 4 || e.Refs[0].Col != 9 {
		t.Errorf("yollar: %d %+v", len(got), e)
	}
	if res.Findings != 1 || p.Findings[0].Rule != "aws-access-key" || p.Findings[0].Severity != "high" || p.Findings[0].Refs[0].Line != 10 {
		t.Fatalf("bulgu: %+v", p.Findings)
	}
	if raw, _ := json.Marshal(p); strings.Contains(string(raw), secret) {
		t.Fatal("ham gizli değer kayda yazıldı")
	}
	if again, _ := s.analyze(p, "app.js", []byte(js)); !again.Unchanged {
		t.Error("değişmeyen dosya yeniden analiz edildi")
	}
	spec := `{"openapi":"3.0.0","paths":{"/api/orders/{id}":{"parameters":[{"name":"id","in":"path"}],"get":{"parameters":[{"name":"expand","in":"query"}]},"delete":{}}}}`
	if _, err := s.analyze(p, "openapi.json", []byte(spec)); err != nil {
		t.Fatal(err)
	}
	for _, e := range p.Endpoints {
		if e.Method == "GET" && e.Path == "/api/orders/{id}" && (len(e.Refs) != 2 || !contains(e.Params, "?expand")) {
			t.Errorf("JS ve OpenAPI kaynağı birleşmedi: %+v", e)
		}
	}
	if _, err := s.analyze(p, "spec.yaml", []byte("openapi: 3.0.0")); err == nil || err.Error() != "yaml" {
		t.Error("YAML sessizce kabul edildi")
	}
	if len(s.words("temel")) < 500 {
		t.Error("gömülü kelime listesi okunamadı")
	}
}

// Keşif hattındaki her adımın aracı araç listesinde, adı ve açıklaması iki dilde
// sözlükte bulunmalıdır. Yeni adım eklenip eşlemesi unutulursa derleme durur.
func TestPipelineMappings(t *testing.T) {
	known := map[string]bool{}
	for _, tl := range tools() {
		known[tl.Name] = true
	}
	dict, err := web.Files.ReadFile("i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, src := range pipeline() {
		if seen[src.ID] {
			t.Errorf("adım iki kez tanımlı: %s", src.ID)
		}
		seen[src.ID] = true
		if src.Tool != "" && !known[src.Tool] {
			t.Errorf("%s adımının aracı araç listesinde yok: %s", src.ID, src.Tool)
		}
		keys := []string{"src." + src.ID, "role." + src.ID, "unit." + src.ID}
		if src.Tool != "" {
			keys = append(keys, "tool."+src.Tool)
		}
		for _, key := range keys {
			if n := strings.Count(string(dict), "'"+key+"':"); n != 2 {
				t.Errorf("sözlükte %s anahtarı %d kez geçiyor, 2 beklenir (tr ve en)", key, n)
			}
		}
	}
	on := enabledSteps(defaultOptions(), &Settings{})
	if len(on) != len(registry) || !on["findomain"] || on["amass"] || on["naabu"] {
		t.Errorf("varsayılan adım kümesi beklenmedik: %v", on)
	}
}

// Kullanıcı kelime listeleri normalleştirilir; hazır listelerde veya başka bir
// kullanıcı listesinde bulunan kelimeler atılır.
func TestWordlists(t *testing.T) {
	s := newStore(t)
	base := len(s.words("temel"))
	added, dup, invalid, err := s.addWordlist("Sirket", []byte("API\nvpn-tr\n*.Portal2.\nbad_word!\nvpn-tr\nwww\n# yorum\n\n"))
	if err != nil || added != 2 || dup != 3 || invalid != 1 {
		t.Fatalf("ekleme: +%d =%d !%d %v", added, dup, invalid, err)
	}
	added, dup, _, err = s.addWordlist("ikinci", []byte("vpn-tr\nyeni-ad\n"))
	if err != nil || added != 1 || dup != 1 {
		t.Fatalf("ikinci liste: +%d =%d %v", added, dup, err)
	}
	if _, _, _, err := s.addWordlist("ikinci", []byte("yeni-ad\nportal2\n")); err != nil {
		t.Fatalf("yeni kelime içermeyen ekleme hata verdi: %v", err)
	}
	if _, _, _, err := s.addWordlist("../kaçış", []byte("a\n")); err != errListName {
		t.Errorf("geçersiz ad kabul edildi: %v", err)
	}
	if _, _, _, err := s.addWordlist("temel", []byte("a\n")); err != errListName {
		t.Errorf("ayrılmış ad kabul edildi: %v", err)
	}
	all := s.words("temel")
	seen := map[string]int{}
	for _, w := range all {
		seen[w]++
	}
	if len(all) != base+3 || seen["vpn-tr"] != 1 || seen["portal2"] != 1 || seen["yeni-ad"] != 1 {
		t.Errorf("birleşik liste: %d kelime (taban %d), %v", len(all), base, seen["vpn-tr"])
	}
	var names []string
	for _, w := range s.wordlists() {
		if w.Kind == "kullanici" {
			names = append(names, w.Name+":"+strconv.Itoa(w.Count))
		}
	}
	if strings.Join(names, ",") != "ikinci:1,sirket:2" {
		t.Errorf("liste özeti: %v", names)
	}
	path, n, err := s.wordFile()
	if err != nil || n != base+3 {
		t.Errorf("birleşik dosya: %d %v", n, err)
	}
	os.Remove(path)
	if !s.removeWordlist("ikinci") || s.removeWordlist("ikinci") || len(s.words("temel")) != base+2 {
		t.Error("liste silinemedi")
	}
}

func TestDiscoverHelpers(t *testing.T) {
	for host, want := range map[string]string{"a.b.example.com": "example.com", "x.example.co.uk": "example.co.uk", "example.com.tr": "example.com.tr", "localhost": ""} {
		if got := regDomain(host); got != want {
			t.Errorf("regDomain(%s) = %s", host, got)
		}
	}
	learned := learnWords([]string{"api-eu-1.dev.example.test", "web03.example.test", "example.test", "x.other.test"}, []string{"example.test"})
	for _, w := range []string{"api-eu-1", "api-eu-2", "api-eu-0", "api-eu", "api", "eu", "dev", "web03", "web04", "web02", "web"} {
		if !contains(learned, w) {
			t.Errorf("öğrenilen kelimelerde %q yok: %v", w, learned)
		}
	}
	if contains(learned, "x") || contains(learned, "other") {
		t.Error("kapsam dışı hosttan kelime öğrenildi")
	}
	if z := subZones([]string{"a.dev.example.test", "b.dev.example.test", "c.example.test"}, []string{"example.test"}, 2, 5); len(z) != 1 || z[0] != "dev.example.test" {
		t.Errorf("alt bölgeler: %v", z)
	}
	for target, want := range map[string]string{"acme.github.io": "GitHub Pages", "bucket.s3-website-eu-west-1.amazonaws.com": "Amazon S3", "x.azurewebsites.net": "Azure App Service", "edge.example.net": ""} {
		if got := takeoverService(target); got != want {
			t.Errorf("takeoverService(%s) = %q", target, got)
		}
	}
	p := &Project{Roots: []string{"example.test"}}
	now := time.Now()
	for _, name := range []string{"shop.partner-corp.test", "*.partner-corp.test", "api.example.test", "x.cloudflare.com", "example.test"} {
		p.candidate(name, "cert", "api.example.test", now)
	}
	p.candidate("partner-corp.test", "csp", "", now)
	if c := p.Candidates["partner-corp.test"]; len(p.Candidates) != 1 || c == nil || strings.Join(c.Evidence, ",") != "cert,csp" {
		t.Errorf("aday kökler: %v", p.Candidates)
	}
	light := lightSteps(defaultOptions(), &Settings{})
	if !contains(light, "certspotter") || !contains(light, "dnsx") || !contains(light, "httpx") || contains(light, "brute") || contains(light, "katana") || contains(light, "naabu") {
		t.Errorf("hafif tur adımları: %v", light)
	}
}

// Hafif tur yalnızca ilk tam taramadan sonra, hafif adımlarla ve "hafif" türüyle açılır.
func TestLightSchedule(t *testing.T) {
	s := newStore(t)
	r := newRunner(s)
	s.mu.Lock()
	p := s.addProject("Hafif", []string{"example.test"}, nil, "80,443", 0, defaultOptions())
	p.Light, p.NextLight = 30, time.Now().Add(-time.Minute)
	s.mu.Unlock()
	r.schedule()
	if len(s.Jobs) != 0 || !p.NextLight.After(time.Now()) {
		t.Fatalf("ilk tam taramadan önce hafif tur açıldı: %d", len(s.Jobs))
	}
	s.mu.Lock()
	p.LastRun, p.NextLight = time.Now().Add(-time.Hour), time.Now().Add(-time.Minute)
	s.mu.Unlock()
	r.schedule()
	if len(s.Jobs) != 1 || s.Jobs[0].Kind != "hafif" {
		t.Fatalf("hafif tur açılmadı: %v", s.Jobs)
	}
	var ids []string
	for _, st := range s.Jobs[0].Steps {
		ids = append(ids, st.Source)
	}
	if got := strings.Join(ids, ","); got != "subfinder,assetfinder,findomain,crtsh,certspotter,dnsx,dnsrec,takeover,httpx" {
		t.Errorf("hafif tur adımları: %s", got)
	}
}
