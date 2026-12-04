package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	telegramBase = "https://api.telegram.org"
	discordHosts = []string{"https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/"}
)

var notifyText = map[string]map[string]string{
	"tr": {"title": "KageFinder · %s", "first": "İlk tarama tamamlandı: %d host, %d servis.", "none": "Tarama tamamlandı, yeni değişiklik yok.", "host": "Yeni host", "servis": "Yeni servis", "devralma": "Sahipsiz CNAME",
		"durum": "Durum değişti", "dns": "DNS değişti", "sertifika": "Sertifikada yeni ad", "more": "… ve %d kayıt daha", "state": "İş durumu: %s", "test": "KageFinder bildirim denemesi başarılı.",
		"tamamlandi": "tamamlandı", "eksik": "eksik tamamlandı", "basarisiz": "başarısız"},
	"en": {"title": "KageFinder · %s", "first": "First scan finished: %d hosts, %d services.", "none": "Scan finished, nothing new.", "host": "New host", "servis": "New service", "devralma": "Dangling CNAME",
		"durum": "Status changed", "dns": "DNS changed", "sertifika": "New certificate name", "more": "… and %d more", "state": "Job state: %s", "test": "KageFinder notification test succeeded.",
		"tamamlandi": "completed", "eksik": "partially completed", "basarisiz": "failed"},
}

// digest, iş boyunca oluşan değişiklikleri tek mesajda özetler. Her değişiklik
// için ayrı mesaj gönderilmez; uzun listeler kısaltılır.
func digest(lang, project, state string, first bool, hosts, services int, changes []ChangeEvent) string {
	t := notifyText[lang]
	if t == nil {
		t = notifyText["tr"]
	}
	var b strings.Builder
	fmt.Fprintf(&b, t["title"]+"\n", project)
	if state != "tamamlandi" {
		fmt.Fprintf(&b, t["state"]+"\n", t[state])
	}
	if first {
		fmt.Fprintf(&b, t["first"], hosts, services)
		return b.String()
	}
	if len(changes) == 0 {
		return b.String() + t["none"]
	}
	// Önce durum değişiklikleri, sonra yeni servisler, sonra diğerleri.
	rank := map[string]int{"devralma": -1, "durum": 0, "servis": 1, "host": 2, "sertifika": 3, "dns": 4}
	sorted := append([]ChangeEvent(nil), changes...)
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && rank[sorted[j].Kind] < rank[sorted[j-1].Kind]; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	const max = 25
	for i, c := range sorted {
		if i == max {
			fmt.Fprintf(&b, t["more"], len(sorted)-max)
			break
		}
		line := "• " + t[c.Kind] + ": " + c.Subject
		switch {
		case c.From != "" && c.To != "":
			line += " (" + c.From + " → " + c.To + ")"
		case c.To != "":
			line += " (" + c.To + ")"
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

func send(ctx context.Context, st Settings, text string) error {
	if len(text) > 1900 {
		text = text[:1900] + "…"
	}
	var failed []string
	post := func(name, target string, body any) {
		data, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		if err != nil {
			failed = append(failed, name+": bağlantı kurulamadı")
			return
		}
		res.Body.Close()
		if res.StatusCode >= 300 {
			failed = append(failed, fmt.Sprintf("%s: HTTP %d", name, res.StatusCode))
		}
	}
	if st.TelegramToken != "" && st.TelegramChat != "" {
		post("telegram", telegramBase+"/bot"+url.PathEscape(st.TelegramToken)+"/sendMessage", map[string]any{"chat_id": st.TelegramChat, "text": text, "disable_web_page_preview": true})
	}
	if st.Discord != "" {
		post("discord", st.Discord, map[string]any{"content": text})
	}
	if len(failed) > 0 {
		return fmt.Errorf("%s", strings.Join(failed, "; "))
	}
	return nil
}

func validDiscord(u string) bool {
	for _, p := range discordHosts {
		if strings.HasPrefix(u, p) {
			return true
		}
	}
	return false
}
