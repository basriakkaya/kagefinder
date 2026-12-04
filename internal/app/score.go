package app

import (
	"regexp"
	"strings"
	"time"
)

// Öncelik puanı, elle incelemeye değer servisleri üste çıkarmak içindir. Bir
// güvenlik bulgusu değildir; her etken kısa bir gerekçe koduyla birlikte döner.

var (
	loginHint = regexp.MustCompile(`(?i)\b(login|log in|sign in|signin|giriş|giris|oturum|admin|dashboard|panel|console|portal|sso|auth|password|parola|şifre)\b`)
	envHint   = regexp.MustCompile(`(^|[.-])(dev|test|stg|stage|staging|qa|uat|beta|demo|preprod|sandbox|internal|intranet|admin|old|legacy|backup|tmp|temp)\d*([.-]|$)`)
	hotTech   = map[string]bool{"jenkins": true, "gitlab": true, "grafana": true, "kibana": true, "phpmyadmin": true, "adminer": true, "jira": true, "confluence": true,
		"sonarqube": true, "nexus": true, "artifactory": true, "rabbitmq": true, "elasticsearch": true, "swagger": true, "swagger ui": true, "graphql": true, "tomcat": true,
		"weblogic": true, "jboss": true, "wordpress": true, "drupal": true, "joomla": true, "keycloak": true, "minio": true, "airflow": true, "portainer": true, "traefik": true}
)

func score(s *Service, h *Host, now time.Time) (int, []string) {
	n := 0
	var why []string
	add := func(points int, code string) { n += points; why = append(why, code) }
	_, host, _ := serviceKey(s.Address)
	if now.Sub(s.First) < 72*time.Hour {
		add(25, "new")
	}
	if len(s.History) > 0 {
		last := s.History[len(s.History)-1]
		if now.Sub(last.At) < 7*24*time.Hour {
			if (last.From == 403 || last.From == 401 || last.From == 404) && last.To >= 200 && last.To < 300 {
				add(30, "opened")
			} else {
				add(12, "changed")
			}
		}
	}
	if i := strings.LastIndexByte(s.Address, ':'); i > 6 && !strings.Contains(s.Address[i:], "/") {
		add(15, "port")
	}
	if loginHint.MatchString(s.Title) {
		add(18, "login")
	}
	if s.Status == 401 || s.Status == 403 {
		add(8, "auth")
	}
	if s.Status >= 500 {
		add(6, "error")
	}
	for _, t := range s.Tech {
		if hotTech[strings.ToLower(t.Name)] {
			add(15, "tech")
			break
		}
	}
	// Üst düzey alan adı (örneğin ".test" veya ".dev") ortam adı sayılmaz.
	name := host
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		name = name[:i]
	}
	if envHint.MatchString(name) {
		add(12, "env")
	}
	if h != nil {
		top := 0
		for src := range h.Sources {
			if !strings.Contains(src, ":") && src != "kapsam" {
				top++
			}
		}
		if top <= 1 {
			add(8, "rare")
		}
	}
	if n > 100 {
		n = 100
	}
	return n, why
}
