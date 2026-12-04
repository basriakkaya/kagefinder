package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Statik analiz yalnızca kullanıcının yüklediği dosyalar üzerinde çalışır ve
// hiçbir ağ isteği yapmaz. Kodda görülen bir yol, canlı olduğu anlamına gelmez.

type token struct {
	kind      byte // i: ad, p: noktalama, s: metin, t: şablon, n: sayı, r: düzenli ifade
	text      string
	line, col int
}

var httpMethods = map[string]bool{"get": true, "post": true, "put": true, "delete": true, "patch": true, "head": true, "options": true}

// lex, JavaScript kaynağını belirteçlere ayırır. Yorumlar atılır; metin ve
// şablon değerleri çözülmüş içerikleriyle, satır ve sütun bilgisiyle döner.
func lex(src string) []token {
	var out []token
	line, col := 1, 1
	i := 0
	adv := func(n int) {
		for k := 0; k < n && i < len(src); k++ {
			if src[i] == '\n' {
				line++
				col = 1
			} else if src[i]&0xC0 != 0x80 {
				col++
			}
			i++
		}
	}
	regexAllowed := func() bool {
		if len(out) == 0 {
			return true
		}
		t := out[len(out)-1]
		switch t.kind {
		case 'n', 's', 't', 'r':
			return false
		case 'i':
			switch t.text {
			case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do":
				return true
			}
			return false
		}
		return t.text != ")" && t.text != "]" && t.text != "}"
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			adv(1)
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				adv(1)
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				adv(len(src) - i)
			} else {
				adv(end + 4)
			}
		case c == '"' || c == '\'':
			l, cl := line, col
			adv(1)
			var b strings.Builder
			for i < len(src) && src[i] != c && src[i] != '\n' {
				if src[i] == '\\' && i+1 < len(src) {
					adv(1)
					if src[i] == 'n' || src[i] == 't' || src[i] == 'r' {
						b.WriteByte(' ')
					} else {
						b.WriteByte(src[i])
					}
					adv(1)
					continue
				}
				b.WriteByte(src[i])
				adv(1)
			}
			adv(1)
			out = append(out, token{'s', b.String(), l, cl})
		case c == '`':
			l, cl := line, col
			adv(1)
			var b strings.Builder
			for i < len(src) && src[i] != '`' {
				if src[i] == '\\' && i+1 < len(src) {
					adv(1)
					b.WriteByte(src[i])
					adv(1)
					continue
				}
				if src[i] == '$' && i+1 < len(src) && src[i+1] == '{' {
					adv(2)
					start, depth := i, 1
					for i < len(src) && depth > 0 {
						switch src[i] {
						case '{':
							depth++
						case '}':
							depth--
						}
						if depth > 0 {
							adv(1)
						}
					}
					b.WriteString("{" + paramName(src[start:i]) + "}")
					adv(1)
					continue
				}
				b.WriteByte(src[i])
				adv(1)
			}
			adv(1)
			out = append(out, token{'t', b.String(), l, cl})
		case c == '/' && regexAllowed():
			l, cl := line, col
			adv(1)
			class := false
			for i < len(src) && src[i] != '\n' && (class || src[i] != '/') {
				if src[i] == '\\' {
					adv(1)
				} else if src[i] == '[' {
					class = true
				} else if src[i] == ']' {
					class = false
				}
				adv(1)
			}
			adv(1)
			for i < len(src) && isIdent(src[i]) {
				adv(1)
			}
			out = append(out, token{'r', "", l, cl})
		case isIdent(c) && !(c >= '0' && c <= '9'):
			l, cl, start := line, col, i
			for i < len(src) && isIdent(src[i]) {
				adv(1)
			}
			out = append(out, token{'i', src[start:i], l, cl})
		case c >= '0' && c <= '9':
			l, cl, start := line, col, i
			for i < len(src) && (isIdent(src[i]) || src[i] == '.') {
				adv(1)
			}
			out = append(out, token{'n', src[start:i], l, cl})
		default:
			out = append(out, token{'p', string(c), line, col})
			adv(1)
		}
	}
	return out
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

var simpleExpr = regexp.MustCompile(`^[\w$]+(\.[\w$]+)*$`)

// paramName, ${...} içindeki ifadeyi yol parametresi adına çevirir. Basit bir
// ad veya üye erişimi değilse parça "dinamik" olarak işaretlenir.
func paramName(expr string) string {
	expr = strings.TrimSpace(expr)
	if !simpleExpr.MatchString(expr) {
		return "dinamik"
	}
	if i := strings.LastIndexByte(expr, '.'); i >= 0 {
		expr = expr[i+1:]
	}
	return expr
}

// urlExpr, start konumundan başlayan "metin + değişken + şablon" zincirini
// yol şablonuna çevirir. İlk bağımsız değişkenin sonuna kadar okur.
func urlExpr(toks []token, start int) (string, int, bool) {
	var b strings.Builder
	i, literal := start, false
	for i < len(toks) {
		t := toks[i]
		switch t.kind {
		case 's', 't':
			b.WriteString(t.text)
			literal = true
			i++
		case 'i':
			name := t.text
			i++
			for i+1 < len(toks) && toks[i].text == "." && toks[i+1].kind == 'i' {
				name = toks[i+1].text
				i += 2
			}
			if i < len(toks) && (toks[i].text == "(" || toks[i].text == "[") {
				name = "dinamik"
				open, shut, depth := toks[i].text, map[string]string{"(": ")", "[": "]"}[toks[i].text], 0
				for i < len(toks) {
					if toks[i].text == open {
						depth++
					} else if toks[i].text == shut {
						depth--
						if depth == 0 {
							i++
							break
						}
					}
					i++
				}
			}
			b.WriteString("{" + name + "}")
		default:
			return b.String(), i, literal
		}
		if i < len(toks) && toks[i].text == "+" {
			i++
			continue
		}
		break
	}
	return b.String(), i, literal
}

// callEnd, i konumundaki "(" için eşleşen ")" konumunu döndürür.
func callEnd(toks []token, i int) int {
	depth := 0
	for ; i < len(toks); i++ {
		switch toks[i].text {
		case "(", "{", "[":
			if toks[i].kind == 'p' {
				depth++
			}
		case ")", "}", "]":
			if toks[i].kind == 'p' {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return len(toks)
}

// optionValue, bir çağrının seçenek nesnesinde "anahtar: 'değer'" çiftini arar.
func optionValue(toks []token, from, to int, keys ...string) (token, int, bool) {
	for i := from; i+2 < to && i+2 < len(toks); i++ {
		if (toks[i].kind == 'i' || toks[i].kind == 's') && toks[i+1].text == ":" {
			for _, k := range keys {
				if strings.EqualFold(toks[i].text, k) {
					return toks[i+2], i + 2, true
				}
			}
		}
	}
	return token{}, 0, false
}

var pathLike = regexp.MustCompile(`^/(api|v\d+|rest|graphql|internal|admin|auth|oauth|services?)(/[\w{}.:~-]*)*/?(\?.*)?$`)

type rawEndpoint struct {
	method, raw string
	line, col   int
}

func scanJS(src string) []rawEndpoint {
	toks := lex(src)
	var out []rawEndpoint
	used := map[int]bool{}
	add := func(method string, at int, raw string, mark int) {
		if raw == "" {
			return
		}
		out = append(out, rawEndpoint{strings.ToUpper(method), raw, toks[at].line, toks[at].col})
		used[mark] = true
	}
	for i := 0; i+2 < len(toks); i++ {
		t := toks[i]
		if t.kind != 'i' || toks[i+1].text != "(" {
			continue
		}
		end := callEnd(toks, i+1)
		name := strings.ToLower(t.text)
		member := i > 0 && toks[i-1].text == "."
		switch {
		case name == "fetch" || (name == "request" && member):
			raw, next, lit := urlExpr(toks, i+2)
			if !lit && toks[i+2].text == "{" {
				if v, at, ok := optionValue(toks, i+2, end, "url"); ok && (v.kind == 's' || v.kind == 't') {
					raw, next, lit = v.text, at+1, true
				}
			}
			if !lit || !looksLikeURL(raw) {
				continue
			}
			method := "GET"
			if v, _, ok := optionValue(toks, next, end, "method"); ok && v.kind == 's' {
				method = v.text
			}
			add(method, i, raw, i+2)
		case httpMethods[name] && member:
			raw, _, lit := urlExpr(toks, i+2)
			if lit && looksLikeURL(raw) {
				add(name, i, raw, i+2)
			}
		case name == "ajax" || name == "axios":
			if toks[i+2].text != "{" {
				if raw, _, lit := urlExpr(toks, i+2); name == "axios" && lit && looksLikeURL(raw) {
					add("GET", i, raw, i+2)
				}
				continue
			}
			v, at, ok := optionValue(toks, i+2, end, "url")
			if !ok {
				continue
			}
			raw, _, lit := urlExpr(toks, at)
			if !lit || !looksLikeURL(raw) {
				continue
			}
			method := "GET"
			if m, _, ok := optionValue(toks, i+2, end, "method", "type"); ok && m.kind == 's' {
				method = m.text
			}
			_ = v
			add(method, i, raw, at)
		case name == "open" && member && toks[i+2].kind == 's' && httpMethods[strings.ToLower(toks[i+2].text)] && i+4 < len(toks) && toks[i+3].text == ",":
			raw, _, lit := urlExpr(toks, i+4)
			if lit && looksLikeURL(raw) {
				add(toks[i+2].text, i, raw, i+4)
			}
		}
	}
	// Çağrıya bağlanamayan ama API yolu biçimindeki metinler yöntemsiz kaydedilir.
	for i, t := range toks {
		if (t.kind == 's' || t.kind == 't') && !used[i] && len(t.text) < 200 && pathLike.MatchString(t.text) {
			out = append(out, rawEndpoint{"", t.text, t.line, t.col})
		}
	}
	return out
}

func looksLikeURL(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "{")
}

var braceParam = regexp.MustCompile(`\{([^{}]*)\}`)

// normalize, ham adresi host, yol şablonu ve parametre listesine ayırır.
func normalize(raw string) (host, path string, params []string, dynamic bool) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		rest := raw[strings.Index(raw, "://")+3:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			host, raw = strings.ToLower(rest[:i]), rest[i:]
		} else {
			host, raw = strings.ToLower(rest), "/"
		}
	}
	query := ""
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw, query = raw[:i], raw[i+1:]
	}
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	seen := map[string]bool{}
	for _, m := range braceParam.FindAllStringSubmatch(raw, -1) {
		if m[1] == "dinamik" || !strings.HasPrefix(raw, "/") {
			dynamic = true
		}
		if !seen[m[1]] && m[1] != "dinamik" {
			seen[m[1]] = true
			params = append(params, m[1])
		}
	}
	if !strings.HasPrefix(raw, "/") {
		dynamic = true
	}
	for _, part := range strings.Split(query, "&") {
		key, _, _ := strings.Cut(part, "=")
		if k, err := url.QueryUnescape(key); err == nil && k != "" && !strings.ContainsAny(k, "{}") && !seen["?"+k] {
			seen["?"+k] = true
			params = append(params, "?"+k)
		}
	}
	if len(raw) > 300 {
		raw = raw[:300]
	}
	return host, raw, params, dynamic
}

/* ---- OpenAPI ---- */

func scanOpenAPI(data []byte) ([]Endpoint, error) {
	var doc struct {
		OpenAPI  string
		Swagger  string
		BasePath string
		Paths    map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("json")
	}
	if doc.OpenAPI == "" && doc.Swagger == "" || len(doc.Paths) == 0 {
		return nil, fmt.Errorf("noapi")
	}
	var out []Endpoint
	for path, ops := range doc.Paths {
		var shared []string
		if raw, ok := ops["parameters"]; ok {
			shared = paramNames(raw)
		}
		for method, raw := range ops {
			if !httpMethods[strings.ToLower(method)] && strings.ToLower(method) != "trace" {
				continue
			}
			var op struct{ Parameters json.RawMessage }
			json.Unmarshal(raw, &op)
			full := strings.TrimSuffix(doc.BasePath, "/") + path
			_, p, params, _ := normalize(full)
			for _, name := range append(shared, paramNames(op.Parameters)...) {
				if !contains(params, name) {
					params = append(params, name)
				}
			}
			out = append(out, Endpoint{Method: strings.ToUpper(method), Path: p, Params: params})
		}
	}
	return out, nil
}

func paramNames(raw json.RawMessage) []string {
	var list []struct{ Name, In string }
	json.Unmarshal(raw, &list)
	var out []string
	for _, p := range list {
		switch p.In {
		case "path":
			out = append(out, p.Name)
		case "query":
			out = append(out, "?"+p.Name)
		}
	}
	return out
}

/* ---- Sır taraması ---- */

type secretRule struct {
	id, severity, confidence string
	re                       *regexp.Regexp
	group                    int
	entropy                  float64
}

// Yalnız metin eşleşmesine dayanan hiçbir kural kritik seviye üretmez.
// Başlık ve gerekçe metinleri arayüz sözlüğünde, kural kimliğiyle tutulur.
var secretRules = []secretRule{
	{"aws-access-key", "high", "high", regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`), 1, 0},
	{"github-token", "high", "high", regexp.MustCompile(`\b(gh[pousr]_[0-9A-Za-z]{36,})\b`), 1, 0},
	{"slack-token", "high", "high", regexp.MustCompile(`\b(xox[baprs]-[0-9A-Za-z-]{10,})\b`), 1, 0},
	{"stripe-secret", "high", "high", regexp.MustCompile(`\b(sk_live_[0-9A-Za-z]{20,})\b`), 1, 0},
	{"private-key", "high", "high", regexp.MustCompile(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)`), 1, 0},
	{"google-api-key", "medium", "high", regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})\b`), 1, 0},
	{"jwt", "low", "medium", regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`), 1, 0},
	{"generic-secret", "low", "low", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|passwd|password|client[_-]?secret)["']?\s*[:=]\s*["']([^"'\s]{16,120})["']`), 1, 3.6},
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]float64{}
	n := 0.0
	for _, r := range s {
		freq[r]++
		n++
	}
	e := 0.0
	for _, f := range freq {
		e -= f / n * math.Log2(f/n)
	}
	return e
}

// mask, değerin yalnızca ilk dört ve son iki karakterini bırakır.
func mask(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("•", len(v))
	}
	return fmt.Sprintf("%s••••%s (%d)", v[:4], v[len(v)-2:], len(v))
}

type rawFinding struct {
	rule      *secretRule
	id, mask  string
	line, col int
}

func scanSecrets(src string) []rawFinding {
	var out []rawFinding
	var lines []int
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			lines = append(lines, i)
		}
	}
	claimed := map[string]bool{}
	for r := range secretRules {
		rule := &secretRules[r]
		for _, m := range rule.re.FindAllStringSubmatchIndex(src, 200) {
			start, end := m[2*rule.group], m[2*rule.group+1]
			value := src[start:end]
			if rule.entropy > 0 && (entropy(value) < rule.entropy || claimed[value]) {
				continue
			}
			claimed[value] = true
			sum := sha256.Sum256([]byte(rule.id + "\x00" + value))
			line := sort.SearchInts(lines, start)
			col := start + 1
			if line > 0 {
				col = start - lines[line-1]
			}
			out = append(out, rawFinding{rule, hex.EncodeToString(sum[:6]), mask(value), line + 1, col})
		}
	}
	return out
}

/* ---- Dosyayı projeye işleme ---- */

type analysis struct {
	Kind      string
	Endpoints int
	Findings  int
	Unchanged bool
}

// analyze, yüklenen dosyayı işler. İçerik özeti değişmediyse yeniden analiz
// edilmez; aynı adla yeni içerik gelirse dosyanın eski konumları kaldırılır.
func (s *Store) analyze(p *Project, name string, data []byte) (analysis, error) {
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	for _, f := range p.Files {
		if f.Name == name && f.Hash == hash {
			return analysis{Kind: f.Kind, Endpoints: f.Endpoints, Findings: f.Findings, Unchanged: true}, nil
		}
	}
	res := analysis{Kind: "js"}
	var eps []Endpoint
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		if list, err := scanOpenAPI(data); err == nil {
			res.Kind, eps = "openapi", list
			for i := range eps {
				eps[i].Refs = []Ref{{File: name, Kind: "openapi"}}
			}
		} else if strings.HasSuffix(strings.ToLower(name), ".json") {
			return res, err
		}
	} else if lower := strings.ToLower(name); strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		return res, fmt.Errorf("yaml")
	}
	if res.Kind == "js" {
		for _, raw := range scanJS(string(data)) {
			host, path, params, dyn := normalize(raw.raw)
			eps = append(eps, Endpoint{Method: raw.method, Path: path, Host: host, Params: params, Dynamic: dyn, Refs: []Ref{{name, raw.line, raw.col, "js"}}})
		}
	}
	p.dropFile(name)
	now := time.Now().UTC()
	index := map[string]*Endpoint{}
	for _, e := range p.Endpoints {
		index[e.Method+" "+e.Host+e.Path] = e
	}
	// Yöntemi bilinmeyen bir yol, aynı yolun yöntemli kaydı varsa ona bağlanır.
	byPath := map[string]*Endpoint{}
	for _, e := range p.Endpoints {
		if e.Method != "" {
			byPath[e.Host+e.Path] = e
		}
	}
	for _, e := range eps {
		if e.Method != "" {
			byPath[e.Host+e.Path] = nil
		}
	}
	for i := range eps {
		e := eps[i]
		key := e.Method + " " + e.Host + e.Path
		old := index[key]
		if old == nil && e.Method == "" {
			old = byPath[e.Host+e.Path]
		}
		if old == nil {
			if len(p.Endpoints) >= 5000 {
				break
			}
			cp := e
			p.Endpoints = append(p.Endpoints, &cp)
			index[key] = &cp
			if e.Method != "" {
				byPath[e.Host+e.Path] = &cp
			}
			res.Endpoints++
			continue
		}
		if len(old.Refs) < 50 {
			old.Refs = append(old.Refs, e.Refs...)
		}
		for _, name := range e.Params {
			if !contains(old.Params, name) {
				old.Params = append(old.Params, name)
			}
		}
		res.Endpoints++
	}
	sort.Slice(p.Endpoints, func(i, j int) bool {
		a, b := p.Endpoints[i], p.Endpoints[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Method < b.Method
	})
	found := map[string]*Finding{}
	for _, f := range p.Findings {
		found[f.ID] = f
	}
	for _, raw := range scanSecrets(string(data)) {
		ref := Ref{name, raw.line, raw.col, res.Kind}
		if f := found[raw.id]; f != nil {
			if len(f.Refs) < 50 {
				f.Refs = append(f.Refs, ref)
			}
		} else {
			f := &Finding{ID: raw.id, Rule: raw.rule.id, Severity: raw.rule.severity, Confidence: raw.rule.confidence, Masked: raw.mask, First: now, Refs: []Ref{ref}}
			p.Findings = append(p.Findings, f)
			found[raw.id] = f
		}
		res.Findings++
	}
	p.Files = append(p.Files, FileRec{Name: name, Hash: hash, Kind: res.Kind, Size: len(data), At: now, Endpoints: res.Endpoints, Findings: res.Findings})
	s.touch(p)
	return res, nil
}

// dropFile, bir dosyadan gelen bütün konumları ve yalnız o dosyaya dayanan
// yol ile bulguları kaldırır.
func (p *Project) dropFile(name string) bool {
	strip := func(refs []Ref) []Ref {
		kept := refs[:0]
		for _, r := range refs {
			if r.File != name {
				kept = append(kept, r)
			}
		}
		return kept
	}
	eps := p.Endpoints[:0]
	for _, e := range p.Endpoints {
		if e.Refs = strip(e.Refs); len(e.Refs) > 0 {
			eps = append(eps, e)
		}
	}
	p.Endpoints = eps
	fs := p.Findings[:0]
	for _, f := range p.Findings {
		if f.Refs = strip(f.Refs); len(f.Refs) > 0 {
			fs = append(fs, f)
		}
	}
	p.Findings = fs
	files := p.Files[:0]
	removed := false
	for _, f := range p.Files {
		if f.Name == name {
			removed = true
			continue
		}
		files = append(files, f)
	}
	p.Files = files
	return removed
}

// dropKind, belirli bir kaynak türünden gelen konumları kaldırır; arşiv ve
// gezinme sonuçları her turda baştan yazılır.
func (p *Project) dropKind(kind string) {
	eps := p.Endpoints[:0]
	for _, e := range p.Endpoints {
		kept := e.Refs[:0]
		for _, r := range e.Refs {
			if r.Kind != kind {
				kept = append(kept, r)
			}
		}
		if e.Refs = kept; len(kept) > 0 {
			eps = append(eps, e)
		}
	}
	p.Endpoints = eps
}

// addEndpoints, yolları mevcut kayıtlarla birleştirir.
func (p *Project) addEndpoints(list []Endpoint) {
	index := map[string]*Endpoint{}
	for _, e := range p.Endpoints {
		index[e.Method+" "+e.Host+e.Path] = e
	}
	for i := range list {
		e := list[i]
		old := index[e.Method+" "+e.Host+e.Path]
		if old == nil {
			if len(p.Endpoints) >= 8000 {
				break
			}
			cp := e
			p.Endpoints = append(p.Endpoints, &cp)
			index[e.Method+" "+e.Host+e.Path] = &cp
			continue
		}
		for _, r := range e.Refs {
			dup := false
			for _, o := range old.Refs {
				dup = dup || o == r
			}
			if !dup && len(old.Refs) < 50 {
				old.Refs = append(old.Refs, r)
			}
		}
		for _, name := range e.Params {
			if !contains(old.Params, name) && len(old.Params) < 20 {
				old.Params = append(old.Params, name)
			}
		}
	}
	sort.Slice(p.Endpoints, func(i, j int) bool {
		a, b := p.Endpoints[i], p.Endpoints[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Method < b.Method
	})
}
