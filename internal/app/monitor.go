package app

import (
	"log"
	"time"
)

// Event, hata akışındaki tek kayıttır. İş hataları ve panel hataları burada
// tutulur; varlık değişiklikleri ve güvenlik bulguları ayrı kayıtlardır.
type Event struct {
	Time    time.Time
	Code    string
	Detail  string
	Project string `json:",omitempty"`
	Source  string `json:",omitempty"`
}

const eventLimit = 200

// record, hata akışına kalıcı bir kayıt ekler. Çağıran kilidi tutmalıdır.
func (s *Store) record(code, detail, project, source string) {
	log.Printf("%s %s %s %s", code, project, source, detail)
	s.Events = append([]Event{{time.Now().UTC(), code, detail, project, source}}, s.Events...)
	if len(s.Events) > eventLimit {
		s.Events = s.Events[:eventLimit]
	}
	s.touchMeta()
}
