package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kagefinder/web"
)

// Version ve Commit derleme sırasında -ldflags ile yazılır.
var (
	Version = "dev"
	Commit  = ""
)

// defaultRepo, güncelleme denetiminin baktığı depodur ("sahip/depo").
// Proje yayımlandığında doldurulur; Ayarlar ekranından değiştirilebilir.
const defaultRepo = "basriakkaya/kagefinder"

var (
	started   = time.Now().UTC()
	repoName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,60}/[A-Za-z0-9_.-]{1,80}$`)
	shotName  = regexp.MustCompile(`^[a-f0-9]{16}\.jpg$`)
	githubAPI = "https://api.github.com"
)

type server struct {
	s     *Store
	r     *runner
	words sync.Mutex // kelime listesi yazımlarını sıraya koyar
}

type counts struct{ Hosts, Resolved, Services, Endpoints, Findings, Certs int }

type projView struct {
	ID        string
	Name      string
	Roots     []string
	Exclude   []string
	Ports     string
	Interval  int
	Paused    bool
	Opt       Options
	Created   time.Time
	LastRun   time.Time `json:",omitzero"`
	NextRun   time.Time `json:",omitzero"`
	Rev       int64
	Bytes     int64
	Light     int       `json:",omitempty"`
	NextLight time.Time `json:",omitzero"`
	Counts    counts
	Steps     map[string]bool // adım kimliği -> bu projede çalışır mı
}

type metaView struct {
	Rev       int64
	Now       time.Time
	Started   time.Time
	Version   string
	Commit    string
	Projects  []projView
	Jobs      []*Job
	Events    []Event
	Tools     []toolInfo
	Pipeline  []pipeInfo
	Settings  settingsView
	Wordlists []WordInfo
	Huge      bool // çok geniş kip kullanılabilir: puredns, massdns ve liste imajda
}

type dataView struct {
	ID         string
	Rev        int64
	Hosts      []*Host
	Services   []*Service
	Certs      []*Cert
	RDAP       []*RDAP
	Endpoints  []*Endpoint
	Findings   []*Finding
	Files      []FileRec
	Changes    []ChangeEvent
	Candidates []*Candidate
}

// guard: panel yalnızca yerel adresten kullanılır; başka bir alan adı üzerinden
// gelen istekler (DNS rebinding) ve site dışı POST'lar reddedilir.
func (sv *server) guard(w http.ResponseWriter, r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		http.Error(w, "PNL-403|", 403)
		return false
	}
	if r.Method == "POST" && (r.Header.Get("X-Kage-Panel") != "1" || r.Header.Get("Sec-Fetch-Site") == "cross-site") {
		http.Error(w, "PNL-403|", 403)
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	return true
}

type apiErr struct {
	status    int
	code, arg string
}

func fail(status int, code, arg string) *apiErr { return &apiErr{status, code, arg} }

// deny, hatayı "KOD|ayrıntı" biçiminde döndürür; metni arayüz kendi dilinde
// yazar. Sunucu ve içerik hataları hata akışına da düşer.
func (sv *server) deny(w http.ResponseWriter, e *apiErr, project string) {
	base := strings.SplitN(e.code, ".", 2)[0]
	if e.status >= 500 || e.status == 413 || base == "CSV-422" || base == "ANL-422" {
		sv.s.mu.Lock()
		sv.s.record(base, e.arg, project, "")
		sv.s.save()
		sv.s.mu.Unlock()
	}
	http.Error(w, e.code+"|"+e.arg, e.status)
}

func sendJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (sv *server) meta(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	s := sv.s
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r.URL.Query().Get("rev") == strconv.FormatInt(s.rev, 10) {
		w.WriteHeader(304)
		return
	}
	v := metaView{Rev: s.rev, Now: time.Now().UTC(), Started: started, Version: Version, Commit: Commit, Events: s.Events, Tools: tools(), Settings: s.Settings.view()}
	v.Wordlists = s.wordlists()
	v.Huge = hugeReady()
	v.Pipeline = pipeline()
	for _, p := range s.ordered() {
		pv := projView{ID: p.ID, Name: p.Name, Roots: p.Roots, Exclude: p.Exclude, Ports: p.Ports, Interval: p.Interval, Paused: p.Paused, Opt: p.Opt,
			Created: p.Created, LastRun: p.LastRun, NextRun: p.NextRun, Light: p.Light, NextLight: p.NextLight, Rev: p.rev, Bytes: p.bytes}
		pv.Steps = enabledSteps(p.Opt, s.Settings)
		pv.Counts = counts{Hosts: len(p.Hosts), Services: len(p.Services), Endpoints: len(p.Endpoints), Findings: len(p.Findings), Certs: len(p.Certs)}
		for _, h := range p.Hosts {
			if live(h) {
				pv.Counts.Resolved++
			}
		}
		v.Projects = append(v.Projects, pv)
	}
	for i := len(s.Jobs) - 1; i >= 0 && len(v.Jobs) < 60; i-- {
		v.Jobs = append(v.Jobs, s.Jobs[i])
	}
	sendJSON(w, v)
}

func (sv *server) data(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	s := sv.s
	s.mu.Lock() // önbellek alanı yazıldığı için yazma kilidi
	p := s.project(r.PathValue("id"))
	if p == nil {
		s.mu.Unlock()
		http.Error(w, "PRJ-404|", 404)
		return
	}
	if r.URL.Query().Get("rev") == strconv.FormatInt(p.rev, 10) {
		s.mu.Unlock()
		w.WriteHeader(304)
		return
	}
	if p.cache == nil || p.cacheRev != p.rev {
		now := time.Now().UTC()
		v := dataView{ID: p.ID, Rev: p.rev, Endpoints: p.Endpoints, Findings: p.Findings, Files: p.Files, Changes: p.Changes,
			Hosts: make([]*Host, 0, len(p.Hosts)), Services: make([]*Service, 0, len(p.Services))}
		for _, h := range p.Hosts {
			v.Hosts = append(v.Hosts, h)
		}
		sort.Slice(v.Hosts, func(i, j int) bool { return v.Hosts[i].Name < v.Hosts[j].Name })
		for addr, x := range p.Services {
			_, host, _ := serviceKey(addr)
			x.Score, x.Why = score(x, p.Hosts[host], now)
			v.Services = append(v.Services, x)
		}
		sort.Slice(v.Services, func(i, j int) bool { return v.Services[i].Address < v.Services[j].Address })
		for _, c := range p.Certs {
			v.Certs = append(v.Certs, c)
		}
		sort.Slice(v.Certs, func(i, j int) bool { return v.Certs[i].Name < v.Certs[j].Name })
		for _, c := range p.Candidates {
			v.Candidates = append(v.Candidates, c)
		}
		sort.Slice(v.Candidates, func(i, j int) bool {
			a, b := v.Candidates[i], v.Candidates[j]
			return len(a.Evidence) > len(b.Evidence) || (len(a.Evidence) == len(b.Evidence) && a.Root < b.Root)
		})
		for _, root := range p.Roots {
			if x := p.RDAP[root]; x != nil {
				v.RDAP = append(v.RDAP, x)
			}
		}
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		json.NewEncoder(zw).Encode(v)
		zw.Close()
		p.cache, p.cacheRev = buf.Bytes(), p.rev
	}
	body := p.cache
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(body)
		return
	}
	if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
		io.Copy(w, zr)
	}
}

type projectInput struct {
	Name     string
	Roots    []string
	Exclude  []string
	Ports    string
	Interval int
	Light    int // hafif tur aralığı, dakika
	Opt      Options
}

func (in *projectInput) clean() *apiErr {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 60 {
		return fail(422, "PRJ-422.name", "")
	}
	if len(in.Roots) > 10 {
		return fail(422, "PRJ-422.roots", "")
	}
	roots := []string{}
	for _, r := range in.Roots {
		r = cleanHost(r)
		if r == "" {
			continue
		}
		if !validHost(r) {
			return fail(422, "PRJ-422.root", clip(r, 80))
		}
		if !contains(roots, r) {
			roots = append(roots, r)
		}
	}
	in.Roots = roots
	if len(in.Exclude) > 2000 {
		return fail(422, "PRJ-422.exlimit", "")
	}
	exclude := []string{}
	for _, e := range in.Exclude {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if strings.Contains(e, "://") {
			key, _, ok := serviceKey(e)
			if !ok {
				return fail(422, "PRJ-422.exclude", clip(e, 80))
			}
			e = key
		} else if !validHost(strings.TrimPrefix(e, "*.")) {
			return fail(422, "PRJ-422.exclude", clip(e, 80))
		}
		if !contains(exclude, e) {
			exclude = append(exclude, e)
		}
	}
	in.Exclude = exclude
	in.Ports = strings.ReplaceAll(in.Ports, " ", "")
	if in.Ports == "" {
		in.Ports = "80,443"
	}
	if !validPorts(in.Ports) {
		return fail(422, "PRJ-422.ports", "")
	}
	switch in.Interval {
	case 0, 1, 3, 6, 12, 24, 72, 168:
	default:
		return fail(422, "PRJ-422.interval", "")
	}
	switch in.Light {
	case 0, 30, 60, 180, 360:
	default:
		return fail(422, "PRJ-422.interval", "")
	}
	in.Opt.Set, in.Opt.V = true, optVersion
	if in.Opt.Brute != "" && in.Opt.Brute != "temel" && in.Opt.Brute != "genis" && in.Opt.Brute != "dev" {
		return fail(422, "PRJ-422.opt", "")
	}
	in.Opt.PortScan = strings.ReplaceAll(in.Opt.PortScan, " ", "")
	if s := in.Opt.PortScan; s != "" && s != "top100" && s != "top1000" && !validPorts(s) {
		return fail(422, "PRJ-422.ports", "")
	}
	return nil
}

func validPorts(list string) bool {
	if !portList.MatchString(list) {
		return false
	}
	for _, p := range strings.Split(list, ",") {
		if n, _ := strconv.Atoi(p); n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) *apiErr {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil || (len(data) > 0 && json.Unmarshal(data, v) != nil) {
		return fail(400, "PNL-400", "")
	}
	return nil
}

func (sv *server) create(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	in := projectInput{Opt: defaultOptions()}
	e := readJSON(w, r, &in)
	if e == nil {
		e = in.clean()
	}
	if e != nil {
		sv.deny(w, e, "")
		return
	}
	s := sv.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Order) >= 50 {
		http.Error(w, "PRJ-422.limit|", 422)
		return
	}
	p := s.addProject(in.Name, in.Roots, in.Exclude, in.Ports, in.Interval, in.Opt)
	p.Light = in.Light
	if s.commit() != nil {
		http.Error(w, "ENV-500|", 500)
		return
	}
	sendJSON(w, map[string]any{"ID": p.ID})
}

// action, tek bir projeyi değiştiren bütün POST isteklerini karşılar.
func (sv *server) action(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	s, id, verb := sv.s, r.PathValue("id"), r.PathValue("verb")
	q := r.URL.Query()
	reply := map[string]any{"ok": true}

	// Kilit dışında okunması gereken gövdeler
	var body []byte
	var in projectInput
	var run struct{ Sources []string }
	var rows []Service
	switch verb {
	case "import", "analyze":
		limit, code := int64(2<<20), "CSV-413"
		if verb == "analyze" {
			limit, code = 8<<20, "ANL-413"
		}
		var err error
		if body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit)); err != nil {
			sv.deny(w, fail(413, code, ""), id)
			return
		}
		if verb == "import" {
			if rows, err = inventory(strings.NewReader(strings.TrimPrefix(string(body), "\ufeff"))); err != nil {
				var ce *csvError
				arg := "0"
				if errors.As(err, &ce) {
					arg = strconv.Itoa(ce.Line)
				}
				sv.deny(w, fail(422, "CSV-422", arg), id)
				return
			}
		}
	case "update":
		e := readJSON(w, r, &in)
		if e == nil {
			e = in.clean()
		}
		if e != nil {
			sv.deny(w, e, id)
			return
		}
	case "run":
		if e := readJSON(w, r, &run); e != nil {
			sv.deny(w, e, id)
			return
		}
		for _, src := range run.Sources {
			if findSource(src) == nil {
				http.Error(w, "JOB-422.source|", 422)
				return
			}
		}
	}
	if verb == "remove" && q.Get("kind") == "project" || verb == "pause" && q.Get("on") == "1" {
		sv.r.cancelProject(id)
	}

	s.mu.Lock()
	p := s.project(id)
	if p == nil && verb == "import" && id == "_" {
		// Proje yokken yapılan CSV içe aktarması kök alan adı olmayan bir proje açar.
		for _, x := range s.ordered() {
			if len(x.Roots) == 0 {
				p = x
				break
			}
		}
		if p == nil {
			p = s.addProject("Envanter", nil, nil, "80,443", 0, Options{})
		}
	}
	if p == nil {
		s.mu.Unlock()
		http.Error(w, "PRJ-404|", 404)
		return
	}
	var e *apiErr
	switch verb {
	case "update":
		p.Name, p.Exclude, p.Ports, p.Opt = in.Name, in.Exclude, in.Ports, in.Opt
		now := time.Now().UTC()
		for _, root := range in.Roots {
			if !contains(p.Roots, root) {
				s.applyHost(p, root, "kapsam", now, false)
			}
		}
		p.Roots = in.Roots
		if p.Light != in.Light {
			p.Light, p.NextLight = in.Light, time.Time{}
		}
		if p.Interval != in.Interval {
			p.Interval, p.NextRun = in.Interval, time.Time{}
			if in.Interval > 0 {
				p.NextRun = now.Add(time.Duration(in.Interval) * time.Hour)
			}
		}
		s.touch(p)
		s.touchMeta()
	case "candidate":
		// Aday kök: kullanıcı onayıyla kapsama eklenir, yok sayılır veya geri alınır.
		c := p.Candidates[q.Get("root")]
		if c == nil {
			e = fail(404, "PRJ-404", "")
			break
		}
		switch q.Get("do") {
		case "add":
			if len(p.Roots) >= 10 {
				e = fail(422, "PRJ-422.roots", "")
				break
			}
			if !contains(p.Roots, c.Root) {
				p.Roots = append(p.Roots, c.Root)
				s.applyHost(p, c.Root, "kapsam", time.Now().UTC(), false)
			}
			delete(p.Candidates, c.Root)
		case "ignore":
			c.Ignored = true
		case "restore":
			c.Ignored = false
		default:
			e = fail(400, "PNL-400", "")
		}
		s.touch(p)
		s.touchMeta()
	case "pause":
		p.Paused = q.Get("on") == "1"
		s.touch(p)
		s.touchMeta()
	case "run":
		if len(p.Roots) == 0 {
			e = fail(422, "JOB-422.noroot", "")
			break
		}
		job, fresh := sv.r.enqueue(p, run.Sources, "elle")
		reply["Job"], reply["Existing"] = job.ID, !fresh
	case "import":
		merged := len(p.Services)
		for _, row := range rows {
			if p.Services[row.Address] == nil {
				merged++
			}
		}
		if merged > serviceLimit {
			e = fail(422, "ENV-020", "")
			break
		}
		added := 0
		for _, row := range rows {
			if s.applyService(p, row, "csv", false) {
				added++
			}
		}
		s.touch(p)
		reply["Added"], reply["Total"], reply["Project"] = added, len(rows), p.ID
	case "analyze":
		name := clip(strings.TrimSpace(q.Get("name")), 120)
		if name == "" || len(body) == 0 {
			e = fail(422, "ANL-422", "empty")
			break
		}
		res, err := s.analyze(p, name, body)
		if err != nil {
			e = fail(422, "ANL-422", err.Error())
			break
		}
		reply["Result"] = res
	case "remove":
		target := q.Get("target")
		switch q.Get("kind") {
		case "service":
			if p.Services[target] == nil {
				e = fail(404, "PRJ-404", "")
				break
			}
			delete(p.Services, target)
			if len(p.Roots) > 0 && !contains(p.Exclude, target) {
				p.Exclude = append(p.Exclude, target)
			}
		case "host":
			if p.Hosts[target] == nil {
				e = fail(404, "PRJ-404", "")
				break
			}
			delete(p.Hosts, target)
			for addr := range p.Services {
				if _, h, _ := serviceKey(addr); h == target {
					delete(p.Services, addr)
				}
			}
			if len(p.Roots) > 0 && !contains(p.Exclude, target) {
				p.Exclude = append(p.Exclude, target)
			}
		case "file":
			if !p.dropFile(target) {
				e = fail(404, "PRJ-404", "")
			}
		case "data":
			p.Hosts, p.Services, p.Certs, p.RDAP = map[string]*Host{}, map[string]*Service{}, map[string]*Cert{}, map[string]*RDAP{}
			p.Endpoints, p.Findings, p.Files, p.Changes, p.LastRun = nil, nil, nil, nil, time.Time{}
			os.RemoveAll(filepath.Join(s.dir, "shots", p.ID))
		case "cache":
			p.Files, p.RDAP = nil, map[string]*RDAP{}
			s.dropHistory(p.ID, true)
		case "project":
			delete(s.projects, p.ID)
			delete(s.dirty, p.ID)
			order := s.Order[:0]
			for _, x := range s.Order {
				if x != p.ID {
					order = append(order, x)
				}
			}
			s.Order = order
			s.dropHistory(p.ID, false)
			s.gone = append(s.gone, p.ID)
			os.RemoveAll(filepath.Join(s.dir, "shots", p.ID))
		default:
			e = fail(400, "PNL-400", "")
		}
		if e == nil {
			if s.projects[p.ID] != nil {
				s.touch(p)
			}
			s.touchMeta()
		}
	default:
		e = fail(404, "PNL-404", "")
	}
	if e == nil && s.commit() != nil {
		s.mu.Unlock()
		http.Error(w, "ENV-500|", 500)
		return
	}
	s.mu.Unlock()
	if e != nil {
		sv.deny(w, e, id)
		return
	}
	sendJSON(w, reply)
}

// dropHistory, bir projenin biten iş kayıtlarını ve istenirse hata kayıtlarını siler.
func (s *Store) dropHistory(pid string, events bool) {
	jobs := s.Jobs[:0]
	for _, j := range s.Jobs {
		if j.Project != pid || j.active() {
			jobs = append(jobs, j)
		}
	}
	s.Jobs = jobs
	if events {
		kept := s.Events[:0]
		for _, ev := range s.Events {
			if ev.Project != pid {
				kept = append(kept, ev)
			}
		}
		s.Events = kept
	}
}

func (sv *server) cancelJob(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	id, _ := strconv.Atoi(r.PathValue("id"))
	if !sv.r.cancel(id) {
		http.Error(w, "JOB-404|", 404)
		return
	}
	sendJSON(w, map[string]any{"ok": true})
}

// saveSettings, yalnızca gönderilen alanları değiştirir. Boş metin alanı temizler.
func (sv *server) saveSettings(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	var in map[string]json.RawMessage
	if e := readJSON(w, r, &in); e != nil {
		sv.deny(w, e, "")
		return
	}
	str := func(k string) (string, bool) {
		raw, ok := in[k]
		if !ok {
			return "", false
		}
		var v string
		json.Unmarshal(raw, &v)
		return strings.TrimSpace(v), true
	}
	s := sv.s
	s.mu.Lock()
	defer s.mu.Unlock()
	st := *s.Settings
	st.Keys = map[string]string{}
	for k, v := range s.Settings.Keys {
		st.Keys[k] = v
	}
	if raw, ok := in["Keys"]; ok {
		var keys map[string]string
		json.Unmarshal(raw, &keys)
		for k, v := range keys {
			k = strings.ToLower(strings.TrimSpace(k))
			if !providerName.MatchString(k) || len(v) > 400 {
				http.Error(w, "SET-422.key|"+clip(k, 30), 422)
				return
			}
			if v = strings.TrimSpace(v); v == "" {
				delete(st.Keys, k)
			} else {
				st.Keys[k] = v
			}
		}
		if len(st.Keys) > 60 {
			http.Error(w, "SET-422.key|", 422)
			return
		}
	}
	for field, dst := range map[string]*string{"GitHubToken": &st.GitHubToken, "PDCPKey": &st.PDCPKey, "TelegramToken": &st.TelegramToken, "TelegramChat": &st.TelegramChat,
		"Discord": &st.Discord, "Lang": &st.Lang, "Repo": &st.Repo, "Branch": &st.Branch} {
		if v, ok := str(field); ok {
			if len(v) > 400 {
				http.Error(w, "SET-422.long|", 422)
				return
			}
			*dst = v
		}
	}
	switch {
	case st.Discord != "" && !validDiscord(st.Discord):
		http.Error(w, "SET-422.discord|", 422)
		return
	case st.Lang != "tr" && st.Lang != "en":
		st.Lang = "tr"
	}
	if st.Repo != "" && !repoName.MatchString(st.Repo) {
		http.Error(w, "SET-422.repo|", 422)
		return
	}
	if st.Branch == "" || !regexp.MustCompile(`^[A-Za-z0-9_./-]{1,60}$`).MatchString(st.Branch) {
		st.Branch = "main"
	}
	if err := st.save(); err != nil {
		s.record("ENV-500", "", "", "")
		http.Error(w, "ENV-500|", 500)
		return
	}
	*s.Settings = st
	s.touchMeta()
	sendJSON(w, map[string]any{"ok": true})
}

// hugeReady, çok geniş kaba kuvvet kipinin bütün parçalarının imajda olup olmadığını söyler.
func hugeReady() bool {
	if _, err := exec.LookPath("puredns"); err != nil {
		return false
	}
	if _, err := exec.LookPath("massdns"); err != nil {
		return false
	}
	_, err := os.Stat(wordlistDirs.huge)
	return err == nil
}

// wordlist, kullanıcı kelime listesini ekler (gövde düz metin) veya ?do=remove ile siler.
func (sv *server) wordlist(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	s, name := sv.s, r.PathValue("name")
	if r.URL.Query().Get("do") == "remove" {
		s.mu.Lock()
		ok := s.removeWordlist(name)
		s.touchMeta()
		s.mu.Unlock()
		if !ok {
			http.Error(w, "WRD-404|", 404)
			return
		}
		sendJSON(w, map[string]any{"ok": true})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 48<<20))
	if err != nil {
		sv.deny(w, fail(413, "WRD-413", ""), "")
		return
	}
	// Dosya işlemleri uzun sürebilir; depo kilidi yalnızca sürüm artışı için alınır.
	sv.words.Lock()
	added, dup, invalid, err := s.addWordlist(name, bytes.TrimPrefix(body, []byte("\ufeff")))
	sv.words.Unlock()
	switch {
	case errors.Is(err, errListName):
		sv.deny(w, fail(422, "WRD-422.name", ""), "")
		return
	case errors.Is(err, errListLimit):
		sv.deny(w, fail(422, "WRD-422.limit", strconv.Itoa(maxListCount)), "")
		return
	case errors.Is(err, errListEmpty):
		sv.deny(w, fail(422, "WRD-422.empty", strconv.Itoa(dup)), "")
		return
	case err != nil:
		sv.deny(w, fail(500, "ENV-500", ""), "")
		return
	}
	s.mu.Lock()
	s.touchMeta()
	s.mu.Unlock()
	sendJSON(w, map[string]any{"Added": added, "Duplicate": dup, "Invalid": invalid})
}

func (sv *server) testNotify(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	sv.s.mu.RLock()
	st := *sv.s.Settings
	sv.s.mu.RUnlock()
	if !st.notifyReady() {
		http.Error(w, "NTF-422|", 422)
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 25*time.Second)
	defer stop()
	text := notifyText[st.Lang]["test"]
	if err := send(ctx, st, text); err != nil {
		sv.deny(w, fail(502, "NTF-500", clip(err.Error(), 200)), "")
		return
	}
	sendJSON(w, map[string]any{"ok": true})
}

// update, depodaki son gönderimi çalışan sürümle karşılaştırır. Panel kendini
// güncellemez; yeni sürüm varsa başlatıcının "update" komutu önerilir.
func (sv *server) update(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	sv.s.mu.RLock()
	repo, branch := sv.s.Settings.Repo, sv.s.Settings.Branch
	sv.s.mu.RUnlock()
	out := map[string]any{"Configured": repo != "", "Repo": repo, "Branch": branch, "Version": Version, "Commit": Commit}
	if repo == "" {
		sendJSON(w, out)
		return
	}
	ctx, stop := context.WithTimeout(r.Context(), 20*time.Second)
	defer stop()
	body, code, err := fetch(ctx, githubAPI+"/repos/"+repo+"/commits/"+branch, 1<<20)
	if err != nil || code != 200 {
		http.Error(w, "UPD-502|"+strconv.Itoa(code), 502)
		return
	}
	var doc struct {
		SHA    string
		Commit struct {
			Message   string
			Committer struct{ Date time.Time }
		}
	}
	if json.Unmarshal(body, &doc) != nil || doc.SHA == "" {
		http.Error(w, "UPD-502|", 502)
		return
	}
	out["Latest"], out["Date"], out["Message"] = doc.SHA, doc.Commit.Committer.Date, clip(strings.SplitN(doc.Commit.Message, "\n", 2)[0], 140)
	out["Known"] = Commit != ""
	out["Newer"] = Commit != "" && !strings.HasPrefix(doc.SHA, Commit) && !strings.HasPrefix(Commit, doc.SHA)
	sendJSON(w, out)
}

func (sv *server) shot(w http.ResponseWriter, r *http.Request) {
	if !sv.guard(w, r) {
		return
	}
	pid, name := r.PathValue("pid"), r.PathValue("name")
	sv.s.mu.RLock()
	known := sv.s.project(pid) != nil
	sv.s.mu.RUnlock()
	if !known || !shotName.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, filepath.Join(sv.s.dir, "shots", pid, name))
}

func asset(name, kind string) http.HandlerFunc {
	body, err := web.Files.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(kind, "text/html") {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		}
		w.Write(body)
	}
}

func (sv *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/meta", sv.meta)
	mux.HandleFunc("GET /api/project/{id}", sv.data)
	mux.HandleFunc("GET /api/shot/{pid}/{name}", sv.shot)
	mux.HandleFunc("GET /api/update", sv.update)
	mux.HandleFunc("POST /api/projects", sv.create)
	mux.HandleFunc("POST /api/project/{id}/{verb}", sv.action)
	mux.HandleFunc("POST /api/job/{id}/cancel", sv.cancelJob)
	mux.HandleFunc("POST /api/settings", sv.saveSettings)
	mux.HandleFunc("POST /api/settings/test", sv.testNotify)
	mux.HandleFunc("POST /api/wordlists/{name}", sv.wordlist)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "kagefinder") })
	mux.HandleFunc("GET /{$}", asset("index.html", "text/html; charset=utf-8"))
	for name, kind := range map[string]string{"app.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "i18n.js": "text/javascript; charset=utf-8",
		"logo.webp": "image/webp", "mark.webp": "image/webp", "favicon.png": "image/png",
		"favicon-mono.png": "image/png", "theme.js": "text/javascript; charset=utf-8"} {
		mux.HandleFunc("GET /"+name, asset(name, kind))
	}
	return mux
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Main, paneli başlatır. Kayıtlı durum okunamazsa veri üzerine yazılmaz;
// panel yalnızca hatayı gösteren sayfayı sunar.
func Main() {
	addr := env("KAGEFINDER_ADDR", ":8080")
	rdapBase, crtBase, dnsResolver = env("KAGEFINDER_RDAP", rdapBase), env("KAGEFINDER_CRT", crtBase), env("KAGEFINDER_RESOLVER", "")
	certspotterBase = env("KAGEFINDER_CERTSPOTTER", certspotterBase)
	if dir := env("KAGEFINDER_WORDLISTS", ""); dir != "" { // imaj dışı kurulumlar için liste dizini
		wordlistDirs.big, wordlistDirs.huge, wordlistDirs.resolvers = filepath.Join(dir, "dns.txt"), filepath.Join(dir, "huge.txt"), filepath.Join(dir, "resolvers.txt")
	}
	telegramBase, githubAPI = env("KAGEFINDER_TELEGRAM", telegramBase), env("KAGEFINDER_GITHUB_API", githubAPI)
	var handler http.Handler
	store, err := open(env("KAGEFINDER_STATE", "/state"), env("KAGEFINDER_SEED", "/data/observations.csv"))
	if err != nil {
		log.Printf("ENV-503 %v", err)
		raw, _ := web.Files.ReadFile("issue.html")
		page := template.Must(template.New("issue").Parse(string(raw)))
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "kagefinder") })
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(503)
			page.Execute(w, map[string]string{"Code": "ENV-503", "Detail": err.Error()})
		})
		handler = mux
	} else {
		run := newRunner(store)
		go run.loop()
		go tools()
		handler = (&server{s: store, r: run}).routes()
	}
	srv := http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 90 * time.Second}
	log.Printf("KageFinder %s (%s) %s", Version, Commit, addr)
	log.Fatal(srv.ListenAndServe())
}
