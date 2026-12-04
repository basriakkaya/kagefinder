package app

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// skipError, bir adımın çalışması için koşul oluşmadığını bildirir; hata
// sayılmaz. Değer, arayüz sözlüğündeki gerekçe kodudur.
type skipError string

func (e skipError) Error() string { return "skip: " + string(e) }

// source, keşif hattındaki tek adımdır. Yeni bir araç eklemek için sarmalayıcı
// yazılır ve registry'ye bir satır eklenir; kuyruk, zaman aşımı, iptal ve hata
// kaydı ortak yürütücüde çözülür.
type source struct {
	ID      string
	Tool    string
	Timeout time.Duration
	Light   bool // hafif turda da çalışır: ucuzdur ve hedefe toplu istek göndermez
	On      func(o Options, st *Settings) bool
	Run     func(ctx context.Context, x *runCtx) (int, error)
}

func always(Options, *Settings) bool { return true }

// registry sırası çalışma sırasıdır: önce pasif adaylar, sonra türetme ve
// çözümleme, ardından DNS'ten türeyen adlar, canlı gözlem ve zenginleştirme.
var registry []source

func init() {
	const m = time.Minute
	registry = []source{
		{"rdap", "", 90 * time.Second, false, always, runRDAP},
		{"subfinder", "subfinder", 8 * m, true, always, runSubfinder},
		{"assetfinder", "assetfinder", 4 * m, true, always, runAssetfinder},
		{"findomain", "findomain", 5 * m, true, always, runFindomain},
		{"crtsh", "", 4 * m, true, always, runCrtsh},
		{"certspotter", "", 3 * m, true, always, runCertspotter},
		{"github", "github-subdomains", 6 * m, false, func(o Options, st *Settings) bool { return st.GitHubToken != "" }, runGitHub},
		{"gau", "gau", 8 * m, false, func(o Options, st *Settings) bool { return o.Archive }, runGau},
		{"amass", "amass", (amassMinutes + 2) * m, false, func(o Options, st *Settings) bool { return o.Amass }, runAmass},
		{"asn", "asnmap", 6 * m, false, func(o Options, st *Settings) bool { return o.ASN && st.PDCPKey != "" }, runASN},
		{"recursive", "subfinder", 10 * m, false, func(o Options, st *Settings) bool { return o.Recursive }, runRecursive},
		{"permute", "alterx", 15 * m, false, func(o Options, st *Settings) bool { return o.Permute }, runPermute},
		{"learn", "dnsx", 20 * m, false, func(o Options, st *Settings) bool { return o.Learn }, runLearn},
		{"brute", "dnsx", 60 * m, false, func(o Options, st *Settings) bool { return o.Brute != "" }, runBrute},
		{"dnsx", "dnsx", 10 * m, true, always, runDNS},
		{"dnsrec", "dnsx", 15 * m, true, func(o Options, st *Settings) bool { return o.Mine }, runMine},
		{"takeover", "dnsx", 5 * m, true, func(o Options, st *Settings) bool { return o.Takeover }, runTakeover},
		{"naabu", "naabu", 30 * m, false, func(o Options, st *Settings) bool { return o.PortScan != "" }, runPorts},
		{"httpx", "httpx", 30 * m, true, always, runHTTP},
		{"vhost", "", 25 * m, false, func(o Options, st *Settings) bool { return o.VHost }, runVHost},
		{"tlsx", "tlsx", 10 * m, false, func(o Options, st *Settings) bool { return o.TLS }, runTLS},
		{"katana", "katana", 20 * m, false, func(o Options, st *Settings) bool { return o.Crawl }, runCrawl},
		{"whatweb", "whatweb", 20 * m, false, always, runWhatWeb},
	}
}

// lightSteps, hafif turda çalışacak adımları verir: pasif kaynaklar, DNS ve
// yalnızca bu turda yeni görülen hostların HTTP gözlemi.
func lightSteps(o Options, st *Settings) []string {
	var out []string
	for _, src := range registry {
		if src.Light && src.On(o, st) {
			out = append(out, src.ID)
		}
	}
	return out
}

// pipeInfo, arayüze adım-araç eşlemesini taşır; eşleme yalnızca registry'de tutulur.
type pipeInfo struct {
	ID   string
	Tool string `json:",omitempty"`
}

func pipeline() []pipeInfo {
	out := make([]pipeInfo, len(registry))
	for i, src := range registry {
		out[i] = pipeInfo{src.ID, src.Tool}
	}
	return out
}

// enabledSteps, bir projenin seçenekleri ve genel ayarlarla hangi adımların çalışacağını verir.
func enabledSteps(o Options, st *Settings) map[string]bool {
	out := make(map[string]bool, len(registry))
	for _, src := range registry {
		out[src.ID] = src.On(o, st)
	}
	return out
}

func findSource(id string) *source {
	for i := range registry {
		if registry[i].ID == id {
			return &registry[i]
		}
	}
	return nil
}

const whatwebLimit = 500

type runner struct {
	s       *Store
	mu      sync.Mutex
	cancels map[int]context.CancelFunc
	wake    chan struct{}
}

func newRunner(s *Store) *runner {
	return &runner{s: s, cancels: map[int]context.CancelFunc{}, wake: make(chan struct{}, 1)}
}

func (r *runner) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// enqueue, proje için iş kuyruğa ekler. Aynı projede bekleyen veya çalışan bir
// iş varsa yenisini başlatmaz ve mevcut işi döndürür. Çağıran kilidi tutmalıdır.
// only boşsa projenin açık adımları, doluysa yalnızca istenen adımlar çalışır.
func (r *runner) enqueue(p *Project, only []string, kind string) (*Job, bool) {
	for _, j := range r.s.Jobs {
		if j.Project == p.ID && j.active() {
			return j, false
		}
	}
	job := &Job{ID: r.s.NextJob, Project: p.ID, Kind: kind, State: "bekliyor", Queued: time.Now().UTC()}
	r.s.NextJob++
	for _, src := range registry {
		if (len(only) == 0 && src.On(p.Opt, r.s.Settings)) || contains(only, src.ID) {
			job.Steps = append(job.Steps, Step{Source: src.ID, State: "bekliyor"})
		}
	}
	r.s.Jobs = append(r.s.Jobs, job)
	r.s.touchMeta()
	r.poke()
	return job, true
}

func (r *runner) cancel(id int) bool {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	for _, j := range r.s.Jobs {
		if j.ID != id || !j.active() {
			continue
		}
		if j.State == "bekliyor" {
			j.State, j.Ended, j.Error = "iptal", time.Now().UTC(), "cancelled-queued"
			for i := range j.Steps {
				j.Steps[i].State = "iptal"
			}
			r.s.touchMeta()
			r.s.commit()
			return true
		}
		r.mu.Lock()
		cancel := r.cancels[id]
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return true
	}
	return false
}

// cancelProject, proje silinirken veya duraklatılırken işlerini kapatır.
func (r *runner) cancelProject(pid string) {
	r.s.mu.RLock()
	var ids []int
	for _, j := range r.s.Jobs {
		if j.Project == pid && j.active() {
			ids = append(ids, j.ID)
		}
	}
	r.s.mu.RUnlock()
	for _, id := range ids {
		r.cancel(id)
	}
}

func (r *runner) loop() {
	tick := time.NewTicker(20 * time.Second)
	for {
		r.schedule()
		for {
			job := r.next()
			if job == nil {
				break
			}
			r.execute(job)
		}
		select {
		case <-r.wake:
		case <-tick.C:
		}
	}
}

// schedule, zamanı gelen ve duraklatılmamış projeler için iş açar.
func (r *runner) schedule() {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	now := time.Now().UTC()
	changed := false
	for _, p := range r.s.ordered() {
		if p.Paused || len(p.Roots) == 0 {
			continue
		}
		// Hafif tur: tam taramayla çakışırsa atlanır, bir sonraki döneme kalır.
		if p.Light > 0 {
			if p.NextLight.IsZero() {
				p.NextLight = now.Add(time.Duration(p.Light) * time.Minute)
				r.s.touch(p)
				changed = true
			} else if !now.Before(p.NextLight) {
				due := p.Interval > 0 && !p.NextRun.IsZero() && !now.Before(p.NextRun)
				if steps := lightSteps(p.Opt, r.s.Settings); !due && len(steps) > 0 && !p.LastRun.IsZero() {
					r.enqueue(p, steps, "hafif")
				}
				p.NextLight = now.Add(time.Duration(p.Light) * time.Minute)
				r.s.touch(p)
				changed = true
			}
		}
		if p.Interval <= 0 {
			continue
		}
		if p.NextRun.IsZero() {
			p.NextRun = now.Add(time.Duration(p.Interval) * time.Hour)
			r.s.touch(p)
			changed = true
			continue
		}
		if now.Before(p.NextRun) {
			continue
		}
		if _, ok := r.enqueue(p, nil, "zamanlanmış"); ok {
			p.NextRun = now.Add(time.Duration(p.Interval) * time.Hour)
			r.s.touch(p)
			changed = true
		}
	}
	if changed {
		r.s.commit()
	}
}

func (r *runner) next() *Job {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	for _, j := range r.s.Jobs {
		if j.State != "bekliyor" {
			continue
		}
		p := r.s.project(j.Project)
		if p == nil || (p.Paused && (j.Kind == "zamanlanmış" || j.Kind == "hafif")) {
			j.State, j.Ended, j.Error = "iptal", time.Now().UTC(), "paused"
			for i := range j.Steps {
				j.Steps[i].State = "iptal"
			}
			r.s.touchMeta()
			continue
		}
		j.State, j.Started = "calisiyor", time.Now().UTC()
		r.s.touchMeta()
		r.s.commit()
		return j
	}
	return nil
}

// runCtx, bir işin adımları arasında paylaşılan durumdur.
type runCtx struct {
	r     *runner
	job   *Job
	pid   string
	roots []string
	ports string
	opt   Options
	set   Settings
	first bool // projenin ilk taraması: değişiklik duyurusu yapılmaz
	wild  map[string]map[string]bool
	wildK bool
}

func (r *runner) execute(job *Job) {
	ctx, cancel := context.WithCancel(context.Background())
	r.mu.Lock()
	r.cancels[job.ID] = cancel
	r.mu.Unlock()
	defer func() {
		cancel()
		r.mu.Lock()
		delete(r.cancels, job.ID)
		r.mu.Unlock()
	}()

	x := &runCtx{r: r, job: job, pid: job.Project}
	r.s.mu.Lock()
	if p := r.s.project(job.Project); p != nil {
		x.roots, x.ports, x.opt, x.set, x.first = append([]string(nil), p.Roots...), p.Ports, p.Opt, *r.s.Settings, p.LastRun.IsZero()
		// Kök alan adları her turda host olarak yer alır; silinmiş olsalar da.
		for _, root := range p.Roots {
			if p.inScope(root) {
				r.s.applyHost(p, root, "kapsam", time.Now().UTC(), false)
			}
		}
		r.s.touch(p)
	}
	r.s.mu.Unlock()

	okSteps, badSteps := 0, 0
	for i := range job.Steps {
		src := findSource(job.Steps[i].Source)
		r.s.mu.Lock()
		if ctx.Err() != nil || r.s.project(job.Project) == nil || src == nil {
			job.Steps[i].State = "iptal"
			r.s.touchMeta()
			r.s.mu.Unlock()
			continue
		}
		job.Steps[i].State, job.Steps[i].Started = "calisiyor", time.Now().UTC()
		r.s.touchMeta()
		r.s.mu.Unlock()

		var count int
		var err error
		stepCtx, stop := context.WithTimeout(ctx, src.Timeout)
		if len(x.roots) == 0 {
			err = skipError("noroot")
		} else {
			count, err = src.Run(stepCtx, x)
		}
		timedOut := stepCtx.Err() == context.DeadlineExceeded
		stop()

		r.s.mu.Lock()
		st := &job.Steps[i]
		st.Count, st.Ended = count, time.Now().UTC()
		job.Processed += count
		var skip skipError
		switch {
		case err == nil:
			st.State = "tamam"
			okSteps++
		case ctx.Err() != nil:
			st.State = "iptal"
		case errors.As(err, &skip):
			st.State, st.Error = "atlandi", string(skip)
		case errors.Is(err, errQuota):
			st.State, st.Error = "kota", "quota"
			badSteps++
			r.s.record("SRC-429", "", job.Project, src.ID)
		case errors.Is(err, errMissing):
			st.State, st.Error = "hata", "missing"
			badSteps++
			r.s.record("SRC-404", "", job.Project, src.ID)
		case timedOut:
			st.State, st.Error, st.Info = "hata", "timeout", src.Timeout.String()
			badSteps++
			r.s.record("SRC-504", src.Timeout.String(), job.Project, src.ID)
		default:
			st.State, st.Error, st.Info = "hata", "failed", clip(err.Error(), 240)
			badSteps++
			r.s.record("SRC-500", clip(err.Error(), 240), job.Project, src.ID)
		}
		r.s.touchMeta()
		r.s.commit()
		r.s.mu.Unlock()
	}

	r.s.mu.Lock()
	job.Ended = time.Now().UTC()
	switch {
	case ctx.Err() != nil:
		job.State, job.Error = "iptal", "cancelled"
	case badSteps == 0:
		job.State = "tamamlandi"
	case okSteps == 0:
		job.State, job.Error = "basarisiz", "allfailed"
	default:
		job.State, job.Error, job.Info = "eksik", "partial", strconv.Itoa(badSteps)
	}
	var text string
	var set Settings
	if p := r.s.project(job.Project); p != nil && job.State != "iptal" {
		if p.Opt.Notify && r.s.Settings.notifyReady() {
			var fresh []ChangeEvent
			for _, c := range p.Changes {
				if !c.At.Before(job.Started) {
					fresh = append(fresh, c)
				}
			}
			// Değişiklik yoksa ve iş sorunsuz bittiyse mesaj gönderilmez.
			if x.first || len(fresh) > 0 || job.State != "tamamlandi" {
				set = *r.s.Settings
				text = digest(set.Lang, p.Name, job.State, x.first, len(p.Hosts), len(p.Services), fresh)
			}
		}
		p.LastRun = job.Ended
		r.s.touch(p)
	}
	r.s.touchMeta()
	r.s.commit()
	r.s.mu.Unlock()

	if text != "" {
		nctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		err := send(nctx, set, text)
		stop()
		if err != nil {
			r.s.mu.Lock()
			r.s.record("NTF-500", clip(err.Error(), 200), job.Project, "")
			r.s.commit()
			r.s.mu.Unlock()
		}
	}
}

/* ---- Adımların ortak yardımcıları ---- */

// hosts, kapsam içindeki hostları seçer.
func (x *runCtx) hosts(pick func(*Host) bool) []string {
	x.r.s.mu.RLock()
	defer x.r.s.mu.RUnlock()
	p := x.r.s.project(x.pid)
	if p == nil {
		return nil
	}
	var out []string
	for name, h := range p.Hosts {
		if p.inScope(name) && (pick == nil || pick(h)) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// apply, adım sonucunu proje hâlâ duruyorsa kilit altında yazar.
func (x *runCtx) apply(fn func(p *Project)) {
	x.r.s.mu.Lock()
	defer x.r.s.mu.Unlock()
	if p := x.r.s.project(x.pid); p != nil {
		fn(p)
		x.r.s.touch(p)
	}
}

// addHosts, kapsam içindeki adları kaynak etiketiyle envantere ekler.
func (x *runCtx) addHosts(names []string, src string) int {
	n, now := 0, time.Now().UTC()
	x.apply(func(p *Project) {
		for _, name := range names {
			if p.inScope(name) {
				n++
				x.r.s.applyHost(p, name, src, now, !x.first)
			}
		}
	})
	return n
}

// perRoot, kök başına çalışan kaynaklarda bir kökün hatasının diğerlerini
// durdurmamasını sağlar; hiçbir kök sonuç vermezse son hata döner.
func (x *runCtx) perRoot(ctx context.Context, fn func(root string) (int, error)) (int, error) {
	total, okAny := 0, false
	var last error
	for _, root := range x.roots {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		n, err := fn(root)
		total += n
		if err != nil {
			last = err
		} else {
			okAny = true
		}
	}
	if !okAny {
		return total, last
	}
	return total, nil
}

// wildcards, her kök için rastgele bir ad sorar; çözülürse o kökte wildcard DNS
// vardır ve türetilmiş adaylar anlamsızdır. Sonuç iş boyunca saklanır.
func (x *runCtx) wildcards(ctx context.Context) map[string]map[string]bool {
	if x.wildK {
		return x.wild
	}
	probe := map[string]string{}
	var names []string
	for _, root := range x.roots {
		b := make([]byte, 6)
		rand.Read(b)
		name := "kgf-" + hex.EncodeToString(b) + "." + root
		probe[name] = root
		names = append(names, name)
	}
	res, err := resolve(ctx, names)
	x.wild = map[string]map[string]bool{}
	for name, d := range res {
		set := map[string]bool{}
		for _, ip := range append(d.A, d.AAAA...) {
			set[ip] = true
		}
		x.wild[probe[name]] = set
	}
	x.wildK = err == nil
	return x.wild
}

func rootOf(host string, roots []string) string {
	best := ""
	for _, r := range roots {
		if (host == r || strings.HasSuffix(host, "."+r)) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

// keepResolved, türetilmiş adaylardan yalnızca çözülenleri envantere yazar.
func (x *runCtx) keepResolved(ctx context.Context, candidates []string, src string) (int, error) {
	known := map[string]bool{}
	for _, h := range x.hosts(nil) {
		known[h] = true
	}
	var fresh []string
	seen := map[string]bool{}
	for _, c := range candidates {
		if !known[c] && !seen[c] {
			seen[c] = true
			fresh = append(fresh, c)
		}
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	res, err := resolve(ctx, fresh)
	n, now := 0, time.Now().UTC()
	x.apply(func(p *Project) {
		for name, d := range res {
			if !p.inScope(name) {
				continue
			}
			x.r.s.applyHost(p, name, src, now, !x.first)
			if h := p.Hosts[name]; h != nil {
				h.DNS = d
				n++
			}
		}
	})
	return n, err
}

/* ---- Adımlar ---- */

func runRDAP(ctx context.Context, x *runCtx) (int, error) {
	return x.perRoot(ctx, func(root string) (int, error) {
		info, err := rdapLookup(ctx, root)
		if err != nil {
			return 0, err
		}
		x.apply(func(p *Project) { p.RDAP[root] = info })
		return 1, nil
	})
}

func (x *runCtx) addFound(found []foundHost) int {
	n, now := 0, time.Now().UTC()
	x.apply(func(p *Project) {
		for _, f := range found {
			if !p.inScope(f.Name) {
				continue
			}
			n++
			x.r.s.applyHost(p, f.Name, "subfinder", now, !x.first)
			for _, provider := range f.Sources {
				x.r.s.applyHost(p, f.Name, "subfinder:"+provider, now, false)
			}
		}
	})
	return n
}

func runSubfinder(ctx context.Context, x *runCtx) (int, error) {
	found, err := subfinder(ctx, x.roots, x.opt.Deep, x.set.providerConfig())
	return x.addFound(found), err
}

func runAssetfinder(ctx context.Context, x *runCtx) (int, error) {
	return x.perRoot(ctx, func(root string) (int, error) {
		names, err := assetfinder(ctx, root)
		return x.addHosts(names, "assetfinder"), err
	})
}

func runFindomain(ctx context.Context, x *runCtx) (int, error) {
	return x.perRoot(ctx, func(root string) (int, error) {
		names, err := findomain(ctx, root)
		return x.addHosts(names, "findomain"), err
	})
}

// amassMinutes, amass'ın kök alan adı başına kendi iç süre sınırıdır; adımın
// zaman aşımı bunun biraz üstünde tutulur ki araç sonucunu yazabilsin.
const amassMinutes = 12

func runAmass(ctx context.Context, x *runCtx) (int, error) {
	per := amassMinutes / max(1, len(x.roots))
	return x.perRoot(ctx, func(root string) (int, error) {
		names, err := amass(ctx, root, max(2, per))
		return x.addHosts(names, "amass"), err
	})
}

func runGitHub(ctx context.Context, x *runCtx) (int, error) {
	if x.set.GitHubToken == "" {
		return 0, skipError("nokey")
	}
	return x.perRoot(ctx, func(root string) (int, error) {
		names, err := githubSubdomains(ctx, root, x.set.GitHubToken)
		return x.addHosts(names, "github"), err
	})
}

func runCrtsh(ctx context.Context, x *runCtx) (int, error) {
	now := time.Now().UTC()
	return x.perRoot(ctx, func(root string) (int, error) {
		certs, err := crtsh(ctx, root)
		if err != nil {
			return 0, err
		}
		n := 0
		x.apply(func(p *Project) {
			for _, c := range certs {
				base := c.Name
				if c.Wildcard {
					base = c.Name[2:]
				}
				if base != root && !p.inScope(base) {
					continue
				}
				n++
				recordCert(p, c, now, !x.first)
				// Wildcard adlardan somut host türetilmez.
				if !c.Wildcard && p.inScope(c.Name) {
					x.r.s.applyHost(p, c.Name, "crtsh", now, !x.first)
				}
			}
		})
		return n, nil
	})
}

func recordCert(p *Project, c Cert, now time.Time, announce bool) {
	old := p.Certs[c.Name]
	if old == nil {
		c.First = now
		p.Certs[c.Name] = &c
		if announce {
			p.change("sertifika", c.Name, "", "", c.Issuer, now)
		}
	} else if c.NotBefore.After(old.NotBefore) {
		old.NotBefore, old.NotAfter, old.Issuer = c.NotBefore, c.NotAfter, c.Issuer
	}
}

func runGau(ctx context.Context, x *runCtx) (int, error) {
	x.apply(func(p *Project) { p.dropKind("arsiv") })
	return x.perRoot(ctx, func(root string) (int, error) {
		urls, err := gau(ctx, root)
		names := map[string]bool{}
		found := make([]crawled, 0, len(urls))
		for _, u := range urls {
			if h := hostOf(u); validHost(h) {
				names[h] = true
			}
			found = append(found, crawled{"", u})
		}
		list := make([]string, 0, len(names))
		for h := range names {
			list = append(list, h)
		}
		n := x.addHosts(list, "gau")
		x.apply(func(p *Project) { p.addEndpoints(urlEndpoints(found, "arsiv", p.inScope, 1500)) })
		return n, err
	})
}

func runASN(ctx context.Context, x *runCtx) (int, error) {
	if x.set.PDCPKey == "" {
		return 0, skipError("nokey")
	}
	return x.perRoot(ctx, func(root string) (int, error) {
		cidrs, err := asnmap(ctx, root, x.set.PDCPKey)
		if err != nil {
			return 0, err
		}
		names, err := ptrNames(ctx, cidrs, 4096)
		return x.addHosts(names, "asn"), err
	})
}

// runRecursive, en az üç host barındıran alt bölgelerde pasif keşfi yineler.
func runRecursive(ctx context.Context, x *runCtx) (int, error) {
	count := map[string]int{}
	for _, h := range x.hosts(nil) {
		root := rootOf(h, x.roots)
		if i := strings.IndexByte(h, '.'); i > 0 && root != "" && h != root {
			if zone := h[i+1:]; zone != root && strings.HasSuffix(zone, "."+root) {
				count[zone]++
			}
		}
	}
	var zones []string
	for z, n := range count {
		if n >= 3 {
			zones = append(zones, z)
		}
	}
	if len(zones) == 0 {
		return 0, skipError("nozones")
	}
	sort.Slice(zones, func(i, j int) bool {
		return count[zones[i]] > count[zones[j]] || (count[zones[i]] == count[zones[j]] && zones[i] < zones[j])
	})
	if len(zones) > 15 {
		zones = zones[:15]
	}
	found, err := subfinder(ctx, zones, false, x.set.providerConfig())
	return x.addFound(found), err
}

func (x *runCtx) plainRoots(ctx context.Context) []string {
	wild := x.wildcards(ctx)
	var out []string
	for _, r := range x.roots {
		if wild[r] == nil {
			out = append(out, r)
		}
	}
	return out
}

func runPermute(ctx context.Context, x *runCtx) (int, error) {
	roots := x.plainRoots(ctx)
	if len(roots) == 0 {
		return 0, skipError("wildcard")
	}
	var seed []string
	for _, h := range x.hosts(nil) {
		if r := rootOf(h, roots); r != "" && h != r {
			seed = append(seed, h)
		}
	}
	if len(seed) == 0 {
		return 0, skipError("nohosts")
	}
	if len(seed) > 400 {
		seed = seed[:400]
	}
	cands, err := alterx(ctx, seed, 40000)
	if err != nil && len(cands) == 0 {
		return 0, err
	}
	var scoped []string
	for _, c := range cands {
		if rootOf(c, roots) != "" {
			scoped = append(scoped, c)
		}
	}
	return x.keepResolved(ctx, scoped, "permute")
}

func runBrute(ctx context.Context, x *runCtx) (int, error) {
	roots := x.plainRoots(ctx)
	if len(roots) == 0 {
		return 0, skipError("wildcard")
	}
	if x.opt.Brute == "dev" {
		return x.bruteHuge(ctx, roots)
	}
	list := x.r.s.words(x.opt.Brute)
	if len(list) == 0 {
		return 0, skipError("nowords")
	}
	var cands []string
	for _, r := range roots {
		for _, w := range list {
			if len(cands) >= bruteLimit {
				break
			}
			cands = append(cands, w+"."+r)
		}
	}
	return x.keepResolved(ctx, cands, "brute")
}

// bruteLimit, dnsx ile tek işte denenecek en çok aday sayısıdır. Daha büyük
// listeler için çok geniş kip (puredns + massdns) kullanılır.
const bruteLimit = 400000

// bruteHuge, bütün kelime katmanlarını puredns ile dener. puredns wildcard
// yanıtlarını kendisi ayıklar; bulunan adlar yine de dnsx ile doğrulanıp yazılır.
func (x *runCtx) bruteHuge(ctx context.Context, roots []string) (int, error) {
	path, count, err := x.r.s.wordFile()
	if err != nil {
		return 0, err
	}
	defer os.Remove(path)
	if count == 0 {
		return 0, skipError("nowords")
	}
	var found []string
	var last error
	okAny := false
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		names, err := puredns(ctx, path, root)
		found = append(found, names...)
		if err != nil {
			last = err
		} else {
			okAny = true
		}
	}
	n, err := x.keepResolved(ctx, found, "brute")
	if !okAny && last != nil {
		return n, last
	}
	return n, err
}

func runDNS(ctx context.Context, x *runCtx) (int, error) {
	hosts := x.hosts(nil)
	if len(hosts) == 0 {
		return 0, skipError("nohosts")
	}
	res, err := dnsx(ctx, hosts)
	wild := x.wildcards(ctx)
	n, now := 0, time.Now().UTC()
	x.apply(func(p *Project) {
		for name, d := range res {
			h := p.Hosts[name]
			if h == nil {
				continue
			}
			if set := wild[rootOf(name, x.roots)]; set != nil && name != rootOf(name, x.roots) {
				for _, ip := range append(d.A, d.AAAA...) {
					if set[ip] {
						d.Wildcard = true
					}
				}
			}
			if d.State == "cozuldu" {
				n++
			}
			if h.DNS != nil && h.DNS.State != d.State && !x.first {
				p.change("dns", name, h.DNS.State, d.State, "", now)
			}
			h.DNS = d
		}
	})
	return n, err
}

func live(h *Host) bool { return h.DNS != nil && h.DNS.State == "cozuldu" }

func runPorts(ctx context.Context, x *runCtx) (int, error) {
	hosts := x.hosts(func(h *Host) bool { return live(h) && !h.DNS.Wildcard })
	if len(hosts) == 0 {
		return 0, skipError("nolive")
	}
	if len(hosts) > 2000 {
		hosts = hosts[:2000]
	}
	open, err := naabu(ctx, hosts, x.opt.PortScan)
	by := map[string][]int{}
	for _, o := range open {
		if !containsInt(by[o.Host], o.Port) {
			by[o.Host] = append(by[o.Host], o.Port)
		}
	}
	n := 0
	x.apply(func(p *Project) {
		for _, name := range hosts {
			if h := p.Hosts[name]; h != nil {
				ports := by[name]
				sort.Ints(ports)
				if len(ports) > 60 { // çok fazla açık port genellikle bir ara katmandır
					ports = ports[:60]
				}
				if err == nil || len(ports) > 0 {
					h.Ports = ports
				}
				n += len(ports)
			}
		}
	})
	return n, err
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func runHTTP(ctx context.Context, x *runCtx) (int, error) {
	pick := live
	if x.job.Kind == "hafif" {
		// Hafif turda yalnızca bu işte ilk kez görülen hostlar gözlenir.
		pick = func(h *Host) bool { return live(h) && !h.First.Before(x.job.Started) }
	}
	hosts := x.hosts(pick)
	if len(hosts) == 0 {
		if x.job.Kind == "hafif" {
			return 0, skipError("nonew")
		}
		return 0, skipError("nolive")
	}
	shotDir := ""
	if x.opt.Shots {
		if _, err := chromePath(); err == nil {
			shotDir, _ = os.MkdirTemp("", "kf-shots-")
			defer os.RemoveAll(shotDir)
		}
	}
	found, err := httpx(ctx, hosts, x.ports, shotDir)
	// Port taramasında bulunan ek portlar ayrıca denenir.
	std := map[string]bool{}
	for _, p := range strings.Split(x.ports, ",") {
		std[p] = true
	}
	var extra []string
	x.r.s.mu.RLock()
	if p := x.r.s.project(x.pid); p != nil {
		for _, name := range hosts {
			if h := p.Hosts[name]; h != nil {
				for _, port := range h.Ports {
					if !std[strconv.Itoa(port)] {
						extra = append(extra, net.JoinHostPort(name, strconv.Itoa(port)))
					}
				}
			}
		}
	}
	x.r.s.mu.RUnlock()
	if len(extra) > 0 && ctx.Err() == nil {
		more, err2 := httpx(ctx, extra, "", shotDir)
		found = append(found, more...)
		if err == nil {
			err = err2
		}
	}
	shots := filepath.Join(x.r.s.dir, "shots", x.pid)
	n := 0
	for i := range found {
		if found[i].Shot != "" {
			sum := sha1.Sum([]byte(found[i].Address))
			name := hex.EncodeToString(sum[:8]) + ".jpg"
			if saveShot(found[i].Shot, filepath.Join(shots, name)) == nil {
				found[i].Shot = name
			} else {
				found[i].Shot = ""
			}
		}
	}
	var fresh []string
	now := time.Now().UTC()
	x.apply(func(p *Project) {
		for _, svc := range found {
			_, host, _ := serviceKey(svc.Address)
			if !p.inScope(host) || p.excluded(svc.Address) {
				continue
			}
			n++
			x.r.s.applyService(p, svc, "httpx", !x.first)
			// İçerik güvenlik politikasında izin verilen adlar: kapsam içindekiler
			// host, diğerleri aday köktür.
			for _, name := range svc.csp {
				name = strings.TrimPrefix(cleanHost(name), "*.")
				switch {
				case p.inScope(name):
					if p.Hosts[name] == nil {
						fresh = append(fresh, name)
					}
					x.r.s.applyHost(p, name, "csp", now, !x.first)
				case validHost(name):
					p.candidate(name, "csp", svc.Address, now)
				}
			}
		}
	})
	x.resolveNew(ctx, fresh)
	return n, err
}

func runTLS(ctx context.Context, x *runCtx) (int, error) {
	var targets []string
	x.r.s.mu.RLock()
	if p := x.r.s.project(x.pid); p != nil {
		for addr, svc := range p.Services {
			if strings.HasPrefix(addr, "https://") && contains(svc.Sources, "httpx") && !svc.Last.Before(x.job.Started.Add(-24*time.Hour)) {
				hp := addr[len("https://"):]
				if !strings.Contains(hp, ":") {
					hp += ":443"
				}
				targets = append(targets, hp)
			}
		}
	}
	x.r.s.mu.RUnlock()
	if len(targets) == 0 {
		return 0, skipError("nolive")
	}
	sort.Strings(targets)
	res, err := tlsx(ctx, targets)
	now := time.Now().UTC()
	var concrete []string
	x.apply(func(p *Project) {
		for target, names := range res {
			for _, raw := range names {
				name := cleanHost(raw)
				if strings.HasPrefix(name, "*.") {
					if base := name[2:]; validHost(base) && (p.inScope(base) || contains(p.Roots, base)) {
						recordCert(p, Cert{Name: name, Wildcard: true, Issuer: "tlsx"}, now, !x.first)
					} else if validHost(base) {
						p.candidate(base, "tls", target, now)
					}
					continue
				}
				if p.inScope(name) && p.Hosts[name] == nil && !contains(concrete, name) {
					concrete = append(concrete, name)
				} else if validHost(name) && !p.inScope(name) {
					p.candidate(name, "tls", target, now)
				}
			}
		}
	})
	if len(concrete) == 0 {
		return 0, err
	}
	// Yeni adlar hemen çözülür; HTTP gözlemleri sonraki turda yapılır.
	x.addHosts(concrete, "tlsx")
	found, _ := resolve(ctx, concrete)
	x.apply(func(p *Project) {
		for name, d := range found {
			if h := p.Hosts[name]; h != nil {
				h.DNS = d
			}
		}
	})
	return len(concrete), err
}

func runCrawl(ctx context.Context, x *runCtx) (int, error) {
	var urls []string
	x.r.s.mu.RLock()
	if p := x.r.s.project(x.pid); p != nil {
		for addr, svc := range p.Services {
			if svc.Status < 400 && contains(svc.Sources, "httpx") && !svc.Last.Before(x.job.Started.Add(-24*time.Hour)) && !p.excluded(addr) {
				urls = append(urls, addr)
			}
		}
	}
	x.r.s.mu.RUnlock()
	if len(urls) == 0 {
		return 0, skipError("nolive")
	}
	sort.Strings(urls)
	if len(urls) > 150 {
		urls = urls[:150]
	}
	found, err := katana(ctx, urls)
	names := map[string]bool{}
	var scripts []string
	visited := map[string]bool{}
	for _, u := range urls {
		visited[hostOf(u)] = true
	}
	for _, c := range found {
		// Zaten bilinen, gezinmenin başladığı hostlar yeni kaynak olarak işaretlenmez.
		if h := hostOf(c.URL); validHost(h) && !visited[h] {
			names[h] = true
		}
		if strings.HasSuffix(strings.SplitN(c.URL, "?", 2)[0], ".js") && len(scripts) < 30 && !contains(scripts, c.URL) {
			scripts = append(scripts, c.URL)
		}
	}
	list := make([]string, 0, len(names))
	for h := range names {
		list = append(list, h)
	}
	x.addHosts(list, "katana")
	n := 0
	x.apply(func(p *Project) {
		p.dropKind("tarama")
		eps := urlEndpoints(found, "tarama", p.inScope, 2500)
		n = len(eps)
		p.addEndpoints(eps)
	})
	// Gezinmede görülen proje betikleri otomatik olarak statik analize girer.
	for _, u := range scripts {
		if ctx.Err() != nil {
			break
		}
		inScope := false
		x.r.s.mu.RLock()
		if p := x.r.s.project(x.pid); p != nil {
			inScope = p.inScope(hostOf(u))
		}
		x.r.s.mu.RUnlock()
		if !inScope {
			continue
		}
		body, code, ferr := fetch(ctx, u, 2<<20)
		if ferr != nil || code != 200 || len(body) == 0 {
			continue
		}
		x.apply(func(p *Project) { x.r.s.analyze(p, u, body) })
	}
	return n, err
}

func runWhatWeb(ctx context.Context, x *runCtx) (int, error) {
	var urls []string
	x.r.s.mu.RLock()
	if p := x.r.s.project(x.pid); p != nil {
		for addr, svc := range p.Services {
			_, host, _ := serviceKey(addr)
			if p.inScope(host) && !p.excluded(addr) && contains(svc.Sources, "httpx") && !svc.Last.Before(x.job.Started.Add(-24*time.Hour)) {
				urls = append(urls, addr)
			}
		}
	}
	x.r.s.mu.RUnlock()
	if len(urls) == 0 {
		return 0, skipError("nolive")
	}
	sort.Strings(urls)
	if len(urls) > whatwebLimit {
		urls = urls[:whatwebLimit]
	}
	found, err := whatweb(ctx, urls)
	x.apply(func(p *Project) {
		for addr, list := range found {
			svc := p.Services[addr]
			if svc == nil {
				continue
			}
			for i := range list {
				list[i].Version = strings.TrimRight(list[i].Version, ", ")
			}
			if len(list) == 0 {
				// WhatWeb'in eski tespitleri bu turda doğrulanmadı; kaldırılır.
				kept := svc.Tech[:0]
				for _, t := range svc.Tech {
					if t.Tool != "WhatWeb" {
						kept = append(kept, t)
					}
				}
				svc.Tech = kept
				continue
			}
			svc.Tech = mergeTech(svc.Tech, list)
		}
	})
	return len(found), err
}

var _ = fmt.Sprint
var _ = io.EOF
