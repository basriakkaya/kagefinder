package app

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kelime listeleri üç katmandır:
//   - gömülü temel liste (ikili dosyanın içinde),
//   - imajla gelen geniş ve çok geniş listeler (/opt/wordlists),
//   - kullanıcının panelden eklediği listeler (<durum>/wordlists/*.txt).
//
// Kullanıcı listesi kaydedilirken satırlar normalleştirilir; gömülü listede,
// imaj listelerinde veya başka bir kullanıcı listesinde zaten bulunan kelimeler
// atılır. Böylece her kelime yalnızca bir yerde durur ve bir kez denenir.

const (
	bigWordlist  = "/opt/wordlists/dns.txt"       // geniş kip, dnsx ile
	hugeWordlist = "/opt/wordlists/huge.txt"      // çok geniş kip, puredns ile
	resolverList = "/opt/wordlists/resolvers.txt" // puredns için açık çözücüler

	maxUserWords = 2_000_000
	maxListCount = 40
)

var (
	wordlistDirs = struct{ big, huge, resolvers string }{bigWordlist, hugeWordlist, resolverList}
	listName     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)

	errListName  = errors.New("wordlist name")
	errListEmpty = errors.New("wordlist empty")
	errListLimit = errors.New("wordlist limit")
)

// WordInfo, arayüzde gösterilen liste özetidir.
type WordInfo struct {
	Name  string
	Kind  string // "gomulu", "imaj", "kullanici"
	Count int
	Bytes int64
	At    time.Time `json:",omitzero"`
}

// normalizeWord, bir satırı denenebilir etikete çevirir; geçersizse boş döner.
// "*.dev", "dev.", "DEV" ve "dev.example.com" gibi girdiler kabul edilir;
// sonuncusu çok etiketli bir aday olarak ("dev.example.com") kalır.
func normalizeWord(line string) string {
	w := strings.ToLower(strings.TrimSpace(line))
	if i := strings.IndexAny(w, " \t,;"); i >= 0 {
		w = w[:i]
	}
	w = strings.TrimPrefix(w, "*.")
	w = strings.Trim(w, ".")
	if w == "" || strings.HasPrefix(w, "#") || len(w) > 120 || !validHost(w+".a.aa") {
		return ""
	}
	return w
}

// scanWords, metindeki geçerli kelimeleri sırayı koruyarak verir.
func scanWords(data []byte, each func(string)) (invalid int) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		raw := sc.Text()
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		if w := normalizeWord(raw); w != "" {
			each(w)
		} else {
			invalid++
		}
	}
	return invalid
}

type wordCache struct {
	mu    sync.Mutex
	files map[string]wordStat // yol -> son bilinen özet
}

type wordStat struct {
	mod   time.Time
	size  int64
	count int
}

var wordStats = wordCache{files: map[string]wordStat{}}

// count, dosyadaki satır sayısını döndürür; dosya değişmediyse yeniden okumaz.
func (c *wordCache) count(path string) (wordStat, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return wordStat{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if st, ok := c.files[path]; ok && st.mod.Equal(fi.ModTime()) && st.size == fi.Size() {
		return st, true
	}
	f, err := os.Open(path)
	if err != nil {
		return wordStat{}, false
	}
	defer f.Close()
	n, buf := 0, make([]byte, 256<<10)
	for {
		k, err := f.Read(buf)
		n += bytes.Count(buf[:k], []byte{'\n'})
		if err != nil {
			break
		}
	}
	st := wordStat{fi.ModTime(), fi.Size(), n}
	c.files[path] = st
	return st, true
}

func (s *Store) wordDir() string { return filepath.Join(s.dir, "wordlists") }

func (s *Store) userLists() []string {
	entries, _ := os.ReadDir(s.wordDir())
	var out []string
	for _, e := range entries {
		if name := strings.TrimSuffix(e.Name(), ".txt"); !e.IsDir() && name != e.Name() && listName.MatchString(name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// wordlists, bütün katmanların özetini verir.
func (s *Store) wordlists() []WordInfo {
	out := []WordInfo{{Name: "temel", Kind: "gomulu", Count: builtinCount(), Bytes: int64(len(builtinWords))}}
	for _, img := range []struct{ name, path string }{{"genis", wordlistDirs.big}, {"dev", wordlistDirs.huge}} {
		if st, ok := wordStats.count(img.path); ok {
			out = append(out, WordInfo{Name: img.name, Kind: "imaj", Count: st.count, Bytes: st.size})
		}
	}
	for _, name := range s.userLists() {
		if st, ok := wordStats.count(filepath.Join(s.wordDir(), name+".txt")); ok {
			out = append(out, WordInfo{Name: name, Kind: "kullanici", Count: st.count, Bytes: st.size, At: st.mod.UTC()})
		}
	}
	return out
}

var builtinN = sync.OnceValue(func() int {
	n := 0
	scanWords([]byte(builtinWords), func(string) { n++ })
	return n
})

func builtinCount() int { return builtinN() }

// loadWords, verilen dosyaların kelimelerini kümeye ekler.
func loadWords(set map[string]bool, order *[]string, paths ...string) {
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		scanWords(data, func(w string) {
			if !set[w] {
				set[w] = true
				if order != nil {
					*order = append(*order, w)
				}
			}
		})
	}
}

// addWordlist, metni name adlı kullanıcı listesine ekler. Liste varsa birleştirilir.
// Dönen sayılar: eklenen, zaten bilindiği için atılan, geçersiz satır.
func (s *Store) addWordlist(name string, data []byte) (added, dup, invalid int, err error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !listName.MatchString(name) || name == "temel" || name == "genis" || name == "dev" {
		return 0, 0, 0, errListName
	}
	existing := s.userLists()
	if !contains(existing, name) && len(existing) >= maxListCount {
		return 0, 0, 0, errListLimit
	}
	known := map[string]bool{}
	scanWords([]byte(builtinWords), func(w string) { known[w] = true })
	loadWords(known, nil, wordlistDirs.big)
	for _, other := range existing {
		if other != name {
			loadWords(known, nil, filepath.Join(s.wordDir(), other+".txt"))
		}
	}
	// Çok geniş liste belleğe alınmaz; onunla çakışma puredns tarafında zararsızdır
	// çünkü o kipte bütün listeler tek dosyada birleştirilip ayıklanır.
	path := filepath.Join(s.wordDir(), name+".txt")
	var list []string
	own := map[string]bool{}
	loadWords(own, &list, path)
	before := len(list)
	invalid = scanWords(data, func(w string) {
		switch {
		case known[w] || own[w]:
			dup++
		case len(list) < maxUserWords:
			own[w] = true
			list = append(list, w)
		}
	})
	added = len(list) - before
	if len(list) == 0 {
		return 0, dup, invalid, errListEmpty
	}
	if added == 0 {
		return 0, dup, invalid, nil
	}
	if err := os.MkdirAll(s.wordDir(), 0o700); err != nil {
		return 0, dup, invalid, err
	}
	return added, dup, invalid, writeAtomic(path, []byte(strings.Join(list, "\n")+"\n"))
}

func (s *Store) removeWordlist(name string) bool {
	if !listName.MatchString(name) {
		return false
	}
	return os.Remove(filepath.Join(s.wordDir(), name+".txt")) == nil
}

// words, kaba kuvvet için tekilleştirilmiş kelime listesini döndürür. Gömülü
// liste ve kullanıcı listeleri her kipte, imajdaki geniş liste "genis" ve "dev"
// kiplerinde eklenir. Çok geniş liste buraya girmez; bkz. wordFile.
func (s *Store) words(mode string) []string {
	set := map[string]bool{}
	var out []string
	scanWords([]byte(builtinWords), func(w string) {
		if !set[w] {
			set[w] = true
			out = append(out, w)
		}
	})
	for _, name := range s.userLists() {
		loadWords(set, &out, filepath.Join(s.wordDir(), name+".txt"))
	}
	if mode == "genis" || mode == "dev" {
		loadWords(set, &out, wordlistDirs.big)
	}
	return out
}

// wordFile, çok geniş kip için bütün katmanları tek dosyada birleştirir ve
// yolunu döndürür. Dosya geçici dizindedir; çağıran siler. Tekilleştirme
// puredns'e bırakılmaz: sıralı birleştirme bellekte küme tutmadan yapılır.
func (s *Store) wordFile() (string, int, error) {
	small := s.words("dev")
	seen := make(map[string]bool, len(small))
	f, err := os.CreateTemp("", "kf-words-*.txt")
	if err != nil {
		return "", 0, err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	n := 0
	for _, word := range small {
		seen[word] = true
		w.WriteString(word)
		w.WriteByte('\n')
		n++
	}
	if huge, err := os.Open(wordlistDirs.huge); err == nil {
		sc := bufio.NewScanner(huge)
		for sc.Scan() {
			if word := normalizeWord(sc.Text()); word != "" && !seen[word] {
				w.WriteString(word)
				w.WriteByte('\n')
				n++
			}
		}
		huge.Close()
	}
	if err := w.Flush(); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", 0, err
	}
	return f.Name(), n, f.Close()
}
