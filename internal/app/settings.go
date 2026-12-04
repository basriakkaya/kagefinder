package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options, bir projede hangi keşif adımlarının çalışacağını belirler.
// Hedefe istek gönderen adımlar proje bazında açılıp kapatılır.
type Options struct {
	Set       bool
	V         int    // seçenek sürümü; yeni varsayılanlar eski projelere bir kez uygulanır
	Deep      bool   // subfinder'ın bütün kaynakları (yavaş)
	Recursive bool   // bulunan alt bölgelerde yeniden pasif keşif
	Permute   bool   // alterx ile ad türetme
	Brute     string // "", "temel", "genis", "dev" (puredns ile çok geniş)
	Learn     bool   // bulunan adlardan kelime öğrenme ve çok seviyeli deneme
	Mine      bool   // DNS kayıt madenciliği ve komşu adreslerde ters DNS
	Takeover  bool   // sahipsiz CNAME tespiti
	VHost     bool   // sanal host keşfi (hedefe istek gönderir)
	TLS       bool   // tlsx ile sertifika adları
	Archive   bool   // gau ile arşiv URL'leri
	Amass     bool   // amass pasif kip (yavaş, bellek ister)
	Crawl     bool   // katana ile gezinme
	PortScan  string // "", "top100", "top1000" veya "8080,8443"
	Shots     bool   // ekran görüntüsü
	ASN       bool   // asnmap + ters DNS
	Notify    bool
}

// optVersion 2: Learn, Mine ve Takeover eklendi; eski projelerde açık başlar.
const optVersion = 2

func (o *Options) upgrade() {
	if o.V < 2 {
		o.Learn, o.Mine, o.Takeover = true, true, true
	}
	o.V = optVersion
}

func defaultOptions() Options {
	return Options{Set: true, V: optVersion, Learn: true, Mine: true, Takeover: true, Recursive: true, Permute: true, Brute: "temel", TLS: true, Archive: true, Crawl: true, Shots: true, Notify: true}
}

// Settings, bütün projeler için geçerli gizli anahtarları ve bildirim
// hedeflerini tutar. Ayrı bir dosyada, 0600 izniyle saklanır ve arayüze
// hiçbir zaman açık değerle gönderilmez.
type Settings struct {
	Keys          map[string]string // subfinder sağlayıcı anahtarları
	GitHubToken   string
	PDCPKey       string
	TelegramToken string
	TelegramChat  string
	Discord       string
	Lang          string // bildirim dili: tr, en
	Repo          string // güncelleme denetimi: sahip/depo
	Branch        string

	path string
}

var providerName = regexp.MustCompile(`^[a-z0-9_]{2,30}$`)

func loadSettings(dir string) *Settings {
	st := &Settings{Keys: map[string]string{}, Lang: "tr", Repo: defaultRepo, Branch: "main", path: filepath.Join(dir, "settings.json")}
	if data, err := os.ReadFile(st.path); err == nil {
		json.Unmarshal(data, st)
	}
	if st.Keys == nil {
		st.Keys = map[string]string{}
	}
	if st.Repo == "" { // eski kurulumlarda boş kaydedilmiş olabilir
		st.Repo = defaultRepo
	}
	return st
}

func (st *Settings) save() error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := writeAtomic(st.path, data); err != nil {
		return err
	}
	return os.Chmod(st.path, 0600)
}

type secretView struct {
	Set  bool
	Tail string `json:",omitempty"`
}

func hide(v string) secretView {
	if v == "" {
		return secretView{}
	}
	tail := ""
	if len(v) > 8 {
		tail = v[len(v)-3:]
	}
	return secretView{true, tail}
}

type settingsView struct {
	Keys          map[string]secretView
	GitHubToken   secretView
	PDCPKey       secretView
	TelegramToken secretView
	TelegramChat  string
	Discord       secretView
	Lang          string
	Repo          string
	Branch        string
}

func (st *Settings) view() settingsView {
	v := settingsView{Keys: map[string]secretView{}, GitHubToken: hide(st.GitHubToken), PDCPKey: hide(st.PDCPKey), TelegramToken: hide(st.TelegramToken),
		TelegramChat: st.TelegramChat, Discord: hide(st.Discord), Lang: st.Lang, Repo: st.Repo, Branch: st.Branch}
	for k, val := range st.Keys {
		v.Keys[k] = hide(val)
	}
	return v
}

func (st *Settings) notifyReady() bool {
	return (st.TelegramToken != "" && st.TelegramChat != "") || st.Discord != ""
}

// providerConfig, subfinder için sağlayıcı dosyasını geçici dizine yazar.
// Anahtar yoksa boş döner ve subfinder anahtarsız kaynaklarla çalışır.
func (st *Settings) providerConfig() string {
	keys := map[string]string{}
	for k, v := range st.Keys {
		keys[k] = v
	}
	if st.GitHubToken != "" && keys["github"] == "" {
		keys["github"] = st.GitHubToken
	}
	if st.PDCPKey != "" && keys["chaos"] == "" {
		keys["chaos"] = st.PDCPKey
	}
	if len(keys) == 0 {
		return ""
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, k := range names {
		b.WriteString(k + ":\n")
		for _, part := range strings.Split(keys[k], ",") {
			if part = strings.TrimSpace(part); part != "" {
				b.WriteString("  - \"" + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(part) + "\"\n")
			}
		}
	}
	path := filepath.Join(os.TempDir(), "kagefinder-providers.yaml")
	if os.WriteFile(path, []byte(b.String()), 0600) != nil {
		return ""
	}
	return path
}
