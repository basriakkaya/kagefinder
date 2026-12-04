// Package web, panelin gömülü arayüz dosyalarını taşır.
package web

import "embed"

//go:embed index.html app.css app.js i18n.js logo.webp mark.webp favicon.png issue.html theme.js favicon-mono.png
var Files embed.FS
