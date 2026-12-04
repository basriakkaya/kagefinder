package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	serviceLimit = 20000
	hostLimit    = 50000
	changeLimit  = 600
	jobLimit     = 100
)

// Seen, bir kaynağın bir hostu ilk ve son gördüğü anı tutar.
type Seen struct{ First, Last time.Time }

// DNS, bir host için son DNS gözlemidir. State değerleri:
// cozuldu, kayit-yok, nxdomain, hata, yanit-yok.
type DNS struct {
	At       time.Time
	State    string
	A        []string `json:",omitempty"`
	AAAA     []string `json:",omitempty"`
	CNAME    []string `json:",omitempty"`
	Wildcard bool     `json:",omitempty"`
}

type Host struct {
	Name        string
	First, Last time.Time
	Sources     map[string]Seen
	DNS         *DNS  `json:",omitempty"`
	Ports       []int `json:",omitempty"` // port taramasında açık bulunanlar
}

// Cert, sertifika şeffaflık kayıtlarında görülen bir addır. Wildcard adlardan
// somut host türetilmez; yalnızca ad olarak saklanır.
type Cert struct {
	Name      string
	Wildcard  bool `json:",omitempty"`
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	First     time.Time
}

type RDAP struct {
	At         time.Time
	Query      string
	Domain     string
	Registrar  string    `json:",omitempty"`
	Registered time.Time `json:",omitzero"`
	Expires    time.Time `json:",omitzero"`
	Updated    time.Time `json:",omitzero"`
	Status     []string  `json:",omitempty"`
}

// Ref, bir yolun veya bulgunun kaynak dosyadaki konumudur.
type Ref struct {
	File string
	Line int
	Col  int
	Kind string
}

type Endpoint struct {
	Method  string
	Path    string
	Host    string   `json:",omitempty"`
	Params  []string `json:",omitempty"`
	Dynamic bool     `json:",omitempty"`
	Refs    []Ref
}

type Finding struct {
	ID         string
	Rule       string
	Severity   string
	Confidence string
	Masked     string
	First      time.Time
	Refs       []Ref
}

type FileRec struct {
	Name      string
	Hash      string
	Kind      string
	Size      int
	At        time.Time
	Endpoints int
	Findings  int
}

// ChangeEvent, varlık değişikliği akışındaki tek kayıttır.
type ChangeEvent struct {
	At      time.Time
	Kind    string // host, servis, durum, dns, sertifika
	Subject string
	From    string `json:",omitempty"`
	To      string `json:",omitempty"`
	Source  string `json:",omitempty"`
}

type Project struct {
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
	Light     int       `json:",omitempty"` // hafif tur aralığı, dakika; 0 kapalı
	NextLight time.Time `json:",omitzero"`

	Candidates map[string]*Candidate `json:",omitempty"`

	Hosts     map[string]*Host
	Services  map[string]*Service
	Certs     map[string]*Cert
	RDAP      map[string]*RDAP
	Endpoints []*Endpoint
	Findings  []*Finding
	Files     []FileRec
	Changes   []ChangeEvent

	rev      int64
	cache    []byte
	cacheRev int64
	bytes    int64
}

type Step struct {
	Source  string
	State   string
	Count   int
	Error   string    `json:",omitempty"` // dil bağımsız kod
	Info    string    `json:",omitempty"` // teknik ayrıntı
	Started time.Time `json:",omitzero"`
	Ended   time.Time `json:",omitzero"`
}

// Job durumları: bekliyor, calisiyor, tamamlandi, eksik, basarisiz, iptal.
type Job struct {
	ID        int
	Project   string
	Kind      string
	State     string
	Queued    time.Time
	Started   time.Time `json:",omitzero"`
	Ended     time.Time `json:",omitzero"`
	Processed int
	Error     string `json:",omitempty"`
	Info      string `json:",omitempty"`
	Steps     []Step
}

func (j *Job) active() bool { return j.State == "bekliyor" || j.State == "calisiyor" }

type Store struct {
	mu    sync.RWMutex
	dir   string
	seed  string
	rev   int64
	dirty map[string]bool
	meta  bool
	gone  []string

	Settings *Settings `json:"-"`

	Version  int
	Order    []string
	Jobs     []*Job
	Events   []Event
	NextJob  int
	projects map[string]*Project
}

var hostPattern = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$`)

func validHost(h string) bool { return len(h) <= 253 && hostPattern.MatchString(h) }

func cleanHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func newID() string {
	b := make([]byte, 5)
	rand.Read(b)
	return "p" + hex.EncodeToString(b)
}

func (s *Store) touchMeta() { s.rev++; s.meta = true }

func (s *Store) touch(p *Project) {
	s.rev++
	p.rev++
	s.dirty[p.ID] = true
}

func (s *Store) project(id string) *Project { return s.projects[id] }

func (s *Store) ordered() []*Project {
	out := make([]*Project, 0, len(s.Order))
	for _, id := range s.Order {
		if p := s.projects[id]; p != nil {
			out = append(out, p)
		}
	}
	return out
}

func initProject(p *Project) {
	if p.Hosts == nil {
		p.Hosts = map[string]*Host{}
	}
	if p.Services == nil {
		p.Services = map[string]*Service{}
	}
	if p.Certs == nil {
		p.Certs = map[string]*Cert{}
	}
	if p.RDAP == nil {
		p.RDAP = map[string]*RDAP{}
	}
	if p.Ports == "" {
		p.Ports = "80,443"
	}
	if !p.Opt.Set {
		p.Opt = defaultOptions()
	}
	p.Opt.upgrade()
	if p.Roots == nil {
		p.Roots = []string{}
	}
	if p.Exclude == nil {
		p.Exclude = []string{}
	}
}

// open, kalıcı durumu yükler. İlk sürümün inventory.json dosyası veya başlangıç
// CSV'si varsa "Yerel envanter" projesine taşınır; eski dosya silinmez.
func open(dir, seed string) (*Store, error) {
	s := &Store{dir: dir, seed: seed, dirty: map[string]bool{}, projects: map[string]*Project{}, Version: 2, NextJob: 1}
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, s); err != nil {
			return nil, fmt.Errorf("meta.json okunamadı: %w", err)
		}
		for _, id := range s.Order {
			data, err := os.ReadFile(filepath.Join(dir, id+".json"))
			if err != nil {
				return nil, fmt.Errorf("%s projesi okunamadı: %w", id, err)
			}
			p := &Project{}
			if err := json.Unmarshal(data, p); err != nil {
				return nil, fmt.Errorf("%s projesi çözümlenemedi: %w", id, err)
			}
			initProject(p)
			p.bytes, p.rev = int64(len(data)), 1
			s.projects[id] = p
		}
		// Panel kapanırken süren işler tamamlanmadı; sonuçları yeniden yazılmaz.
		for _, j := range s.Jobs {
			if j.active() {
				was := j.State
				j.State, j.Ended = "iptal", time.Now().UTC()
				j.Error = "restart"
				if was == "bekliyor" {
					j.Error = "restart-queued"
				}
				for i := range j.Steps {
					if j.Steps[i].State == "calisiyor" || j.Steps[i].State == "bekliyor" {
						j.Steps[i].State = "iptal"
					}
				}
				s.meta = true
			}
		}
	case os.IsNotExist(err):
		if err := s.migrate(); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	s.Settings = loadSettings(dir)
	s.rev = time.Now().UnixNano() / 1e6 // yeniden başlatmada istemci önbelleği geçersiz kalsın
	return s, s.save()
}

func (s *Store) migrate() error {
	var rows []Service
	legacy, err := os.ReadFile(filepath.Join(s.dir, "inventory.json"))
	if err == nil {
		if err := json.Unmarshal(legacy, &rows); err != nil {
			return fmt.Errorf("eski inventory.json çözümlenemedi: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if f, err := os.Open(s.seed); err == nil {
		rows, err = inventory(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("başlangıç CSV'si okunamadı: %w", err)
		}
	}
	s.meta = true
	if len(rows) == 0 {
		return nil
	}
	p := s.addProject("Envanter", nil, nil, "80,443", 0, Options{})
	for _, row := range rows {
		s.applyService(p, row, "csv", false)
	}
	p.Changes = nil
	return nil
}

func (s *Store) addProject(name string, roots, exclude []string, ports string, interval int, opt Options) *Project {
	opt.Set = true
	p := &Project{ID: newID(), Name: name, Roots: roots, Exclude: exclude, Ports: ports, Interval: interval, Opt: opt, Created: time.Now().UTC()}
	initProject(p)
	s.projects[p.ID] = p
	s.Order = append(s.Order, p.ID)
	now := time.Now().UTC()
	for _, r := range roots {
		s.applyHost(p, r, "kapsam", now, false)
	}
	s.touch(p)
	s.touchMeta()
	return p
}

// inScope, hostun proje köklerinden birine ait olup olmadığını ve hariç tutma
// listesinde yer almadığını denetler. Kapsam dışı hostlara istek gönderilmez.
func (p *Project) inScope(host string) bool {
	if !validHost(host) {
		return false
	}
	ok := false
	for _, r := range p.Roots {
		if host == r || strings.HasSuffix(host, "."+r) {
			ok = true
			break
		}
	}
	if !ok {
		return false
	}
	for _, e := range p.Exclude {
		if strings.Contains(e, "://") {
			continue
		}
		if e == host || (strings.HasPrefix(e, "*.") && (strings.HasSuffix(host, e[1:]) || host == e[2:])) {
			return false
		}
	}
	return true
}

func (p *Project) excluded(address string) bool {
	for _, e := range p.Exclude {
		if e == address {
			return true
		}
	}
	return false
}

func (p *Project) change(kind, subject, from, to, source string, at time.Time) {
	p.Changes = append([]ChangeEvent{{at, kind, subject, from, to, source}}, p.Changes...)
	if len(p.Changes) > changeLimit {
		p.Changes = p.Changes[:changeLimit]
	}
}

// applyHost, bir kaynağın gördüğü hostu tek varlık altında birleştirir.
func (s *Store) applyHost(p *Project, name, source string, at time.Time, announce bool) bool {
	h := p.Hosts[name]
	created := h == nil
	if created {
		if len(p.Hosts) >= hostLimit {
			return false
		}
		h = &Host{Name: name, First: at, Last: at, Sources: map[string]Seen{}}
		p.Hosts[name] = h
		if announce {
			p.change("host", name, "", "", source, at)
		}
	}
	seen, ok := h.Sources[source]
	if !ok || at.Before(seen.First) {
		seen.First = at
	}
	if at.After(seen.Last) {
		seen.Last = at
	}
	h.Sources[source] = seen
	if at.Before(h.First) {
		h.First = at
	}
	if at.After(h.Last) {
		h.Last = at
	}
	return created
}

// applyService, yeni gözlemi kayıtlı servisle birleştirir. Daha eski bir gözlem
// son durumu geriye çevirmez; ek alanlar yalnızca daha yeni gözlemden alınır.
func (s *Store) applyService(p *Project, in Service, source string, announce bool) bool {
	old := p.Services[in.Address]
	if old == nil {
		if len(p.Services) >= serviceLimit {
			return false
		}
		in.Sources = []string{source}
		c := in
		p.Services[in.Address] = &c
		if announce {
			p.change("servis", in.Address, "", fmt.Sprint(in.Status), source, in.Last)
		}
		return true
	}
	merged := fold(in.Address, append(old.points(), in.points()...))
	newer := !in.Last.Before(old.Last)
	// Durum kodu değişimi, ilk taramada bile kaydedilir; yeni servis duyurusu ise ilk turdan sonra başlar.
	if (announce || source != "csv") && merged.Status != old.Status {
		p.change("durum", in.Address, fmt.Sprint(old.Status), fmt.Sprint(merged.Status), source, merged.Last)
	}
	merged.Title, merged.Server, merged.Location, merged.CDN, merged.Tech, merged.Sources, merged.Shot = old.Title, old.Server, old.Location, old.CDN, old.Tech, old.Sources, old.Shot
	if in.Shot != "" {
		merged.Shot = in.Shot
	}
	if newer && source != "csv" {
		merged.Title, merged.Server, merged.Location, merged.CDN = in.Title, in.Server, in.Location, in.CDN
	}
	if len(in.Tech) > 0 {
		merged.Tech = mergeTech(merged.Tech, in.Tech)
	}
	if !contains(merged.Sources, source) {
		merged.Sources = append(merged.Sources, source)
		sort.Strings(merged.Sources)
	}
	*old = merged
	return false
}

func mergeTech(old, in []Tech) []Tech {
	tool := map[string]bool{}
	for _, t := range in {
		tool[t.Tool] = true
	}
	out := in
	for _, t := range old {
		if !tool[t.Tool] {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".incoming-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// save, yalnızca değişen projeleri ve gerekiyorsa üst veriyi diske yazar.
// Çağıran yazma kilidini tutmalıdır.
func (s *Store) save() error {
	var failed error
	for id := range s.dirty {
		p := s.projects[id]
		if p == nil {
			delete(s.dirty, id)
			continue
		}
		data, err := json.Marshal(p)
		if err == nil {
			err = writeAtomic(filepath.Join(s.dir, id+".json"), data)
		}
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		p.bytes = int64(len(data))
		delete(s.dirty, id)
	}
	if s.meta {
		if len(s.Jobs) > jobLimit {
			kept := s.Jobs[:0]
			drop := len(s.Jobs) - jobLimit
			for _, j := range s.Jobs {
				if drop > 0 && !j.active() {
					drop--
					continue
				}
				kept = append(kept, j)
			}
			s.Jobs = kept
		}
		data, err := json.Marshal(s)
		if err == nil {
			err = writeAtomic(filepath.Join(s.dir, "meta.json"), data)
		}
		if err != nil {
			failed = errors.Join(failed, err)
		} else {
			s.meta = false
		}
	}
	if failed == nil {
		for _, id := range s.gone {
			os.Remove(filepath.Join(s.dir, id+".json"))
		}
		s.gone = nil
	}
	return failed
}

// commit, save'i çağırır ve yazma hatasını hata akışına düşürür.
func (s *Store) commit() error {
	err := s.save()
	if err != nil {
		s.record("ENV-500", "", "", "")
	}
	return err
}
