package web

import (
	"regexp"
	"strings"
	"testing"
)

// Her arayüz metninin İngilizce karşılığı ve her kod anahtarının iki dilde de
// bulunması derleme sırasında denetlenir; eksik çeviriyle imaj oluşmaz.
func TestTranslations(t *testing.T) {
	app, _ := Files.ReadFile("app.js")
	dict, _ := Files.ReadFile("i18n.js")
	src := string(dict)
	enStart, codes := strings.Index(src, "const EN={"), strings.Index(src, "const CODES={")
	en := src[enStart:codes]
	key := regexp.MustCompile(`\bT\('((?:[^'\\]|\\.)*)'`)
	missing := map[string]bool{}
	for _, m := range key.FindAllStringSubmatch(string(app), -1) {
		if !strings.Contains(en, "'"+m[1]+"':") {
			missing[m[1]] = true
		}
	}
	for k := range missing {
		t.Errorf("İngilizce karşılığı yok: %q", k)
	}
	trStart, enCodes := strings.Index(src, "{tr:{"), strings.Index(src, "},en:{")
	end := strings.Index(src, "}};")
	if trStart < 0 || enCodes < 0 || end < 0 {
		t.Fatal("CODES bölümü bulunamadı")
	}
	ck := regexp.MustCompile(`'([a-z]+\.[A-Za-z0-9._-]+)':`)
	set := func(s string) map[string]bool {
		out := map[string]bool{}
		for _, m := range ck.FindAllStringSubmatch(s, -1) {
			out[m[1]] = true
		}
		return out
	}
	tr, eng := set(src[trStart:enCodes]), set(src[enCodes:end])
	for k := range tr {
		if !eng[k] {
			t.Errorf("kod yalnız Türkçede var: %s", k)
		}
	}
	for k := range eng {
		if !tr[k] {
			t.Errorf("kod yalnız İngilizcede var: %s", k)
		}
	}
	if len(tr) < 150 {
		t.Errorf("kod sözlüğü okunamadı: %d anahtar", len(tr))
	}
}

// Tema adları üç yerde geçer: app.js (THEMES), theme.js (açılışta uygulama) ve
// app.css (değişken kümeleri). Biri eksik kalırsa derleme durur.
func TestThemes(t *testing.T) {
	app, _ := Files.ReadFile("app.js")
	boot, _ := Files.ReadFile("theme.js")
	css, _ := Files.ReadFile("app.css")
	list := regexp.MustCompile(`const THEMES=\[([^\]]+)\]`).FindSubmatch(app)
	if list == nil {
		t.Fatal("THEMES listesi bulunamadı")
	}
	names := regexp.MustCompile(`'([a-z]+)'`).FindAllStringSubmatch(string(list[1]), -1)
	if len(names) < 2 {
		t.Fatalf("en az iki tema beklenir: %d", len(names))
	}
	need := []string{"--s0:", "--ink:", "--eye:", "--eye-rgb:", "--glow:", "--ok:", "--redir:", "--deny:", "--client:", "--server:", "--info:"}
	for _, m := range names {
		name := m[1]
		if !strings.Contains(string(boot), "'"+name+"'") {
			t.Errorf("theme.js %q temasını tanımıyor", name)
		}
		start := strings.Index(string(css), ":root[data-theme="+name+"]{")
		if start < 0 {
			t.Errorf("app.css içinde %q değişken kümesi yok", name)
			continue
		}
		block := string(css)[start:]
		block = block[:strings.Index(block, "}")]
		for _, v := range need {
			if !strings.Contains(block, v) {
				t.Errorf("%q temasında %s eksik", name, v)
			}
		}
	}
}
