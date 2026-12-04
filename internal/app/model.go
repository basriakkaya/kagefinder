package app

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// csvError, içe aktarmanın reddedildiği satırı taşır; 0 başlık hatasıdır.
type csvError struct{ Line int }

func (e *csvError) Error() string { return fmt.Sprintf("csv line %d", e.Line) }

// historyLimit, bir servis için saklanan durum değişikliği sayısının üst sınırıdır.
const historyLimit = 20

// Change, bir servisin HTTP durum kodunun değiştiği anı kaydeder.
type Change struct {
	At       time.Time
	From, To int
}

// Tech, bir yanıt üzerinde tespit edilen teknolojiyi kanıtıyla birlikte tutar.
type Tech struct {
	Name     string
	Version  string `json:",omitempty"`
	Tool     string
	Evidence string
	At       time.Time
}

// Service, şema + host + port üçlüsüyle tanımlanan tek bir servis gözlemidir.
// Eski inventory.json kayıtlarında yalnızca ilk dört alan bulunur.
type Service struct {
	Address     string
	Status      int
	First, Last time.Time
	History     []Change `json:",omitempty"`
	Title       string   `json:",omitempty"`
	Server      string   `json:",omitempty"`
	Location    string   `json:",omitempty"`
	CDN         string   `json:",omitempty"`
	Tech        []Tech   `json:",omitempty"`
	Sources     []string `json:",omitempty"`
	Shot        string   `json:",omitempty"` // ekran görüntüsü dosya adı
	Score       int      `json:",omitempty"` // görünüm kurulurken hesaplanır
	Why         []string `json:",omitempty"`

	csp []string // httpx'in CSP başlığında gördüğü adlar; saklanmaz
}

type point struct {
	at   time.Time
	code int
}

// fold, zaman damgalı gözlemleri tek servis kaydına indirger. Aynı gözlem kaç
// kez gelirse gelsin sonuç değişmez; geçmiş yalnızca kod değiştiğinde büyür.
// Aynı ana ait çelişen gözlemlerde listede sonra gelen geçerlidir.
func fold(address string, pts []point) Service {
	sort.SliceStable(pts, func(i, j int) bool { return pts[i].at.Before(pts[j].at) })
	kept := pts[:0]
	for _, p := range pts {
		if n := len(kept); n > 0 && kept[n-1].at.Equal(p.at) {
			kept[n-1] = p
			continue
		}
		kept = append(kept, p)
	}
	last := kept[len(kept)-1]
	s := Service{Address: address, First: kept[0].at, Last: last.at, Status: last.code}
	for i := 1; i < len(kept); i++ {
		if kept[i].code != kept[i-1].code {
			s.History = append(s.History, Change{kept[i].at, kept[i-1].code, kept[i].code})
		}
	}
	if n := len(s.History); n > historyLimit {
		s.History = append([]Change(nil), s.History[n-historyLimit:]...)
	}
	return s
}

// points, kayıtlı bir servisi yeniden birleştirilebilir gözlem noktalarına açar.
func (s Service) points() []point {
	first := s.Status
	if len(s.History) > 0 {
		first = s.History[0].From
	}
	pts := []point{{s.First, first}}
	for _, c := range s.History {
		pts = append(pts, point{c.At, c.To})
	}
	return append(pts, point{s.Last, s.Status})
}

// serviceKey, bir HTTP(S) kök adresini envanter anahtarına çevirir:
// küçük harf host, varsayılan port atılır.
func serviceKey(raw string) (key, host string, ok bool) {
	address, err := url.Parse(raw)
	if err != nil || address.Hostname() == "" || address.User != nil ||
		(address.Scheme != "http" && address.Scheme != "https") {
		return "", "", false
	}
	h := strings.ToLower(address.Host)
	if address.Scheme == "https" {
		h = strings.TrimSuffix(h, ":443")
	}
	if address.Scheme == "http" {
		h = strings.TrimSuffix(h, ":80")
	}
	return address.Scheme + "://" + h, strings.ToLower(address.Hostname()), true
}

// inventory, observed_at,url,status biçimindeki CSV'yi servis kayıtlarına çevirir.
// Tek bir hatalı satır bütün dosyayı reddettirir; kısmi içe aktarma yapılmaz.
func inventory(input io.Reader) ([]Service, error) {
	reader := csv.NewReader(input)
	header, err := reader.Read()
	if err != nil || len(header) != 3 || strings.Join(header, ",") != "observed_at,url,status" {
		return nil, &csvError{}
	}
	seen := make(map[string][]point)
	for {
		fields, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			line, _ := reader.FieldPos(0)
			return nil, &csvError{line + 1}
		}
		stamp, err := time.Parse(time.RFC3339, fields[0])
		address, parseErr := url.Parse(fields[1])
		code, codeErr := strconv.Atoi(fields[2])
		key, _, keyOK := serviceKey(fields[1])
		if err != nil || parseErr != nil || !keyOK || (address.Path != "" && address.Path != "/") ||
			address.RawQuery != "" || address.Fragment != "" || codeErr != nil || code < 100 || code > 599 {
			line, _ := reader.FieldPos(0)
			return nil, &csvError{line}
		}
		seen[key] = append(seen[key], point{stamp.UTC(), code})
	}
	rows := make([]Service, 0, len(seen))
	for key, pts := range seen {
		rows = append(rows, fold(key, pts))
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Address < rows[j].Address })
	return rows, nil
}
