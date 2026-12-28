package osint

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const (
	publishedPriorityJSONLD   = 0
	publishedPriorityMetaProp = 1
	publishedPriorityMetaName = 2
	publishedPriorityTime     = 3
	maxPublishedScriptBytes   = 256 * 1024
	minPublishedYear          = 1995
	publishedFutureSkew       = 24 * time.Hour
)

var publishedLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02T15:04",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04",
	"2006-01-02",
	"2006/01/02",
	"02/01/2006 15:04:05",
	"02/01/2006 15:04",
	"02/01/2006",
	"01/02/2006",
	"2 January 2006",
	"January 2, 2006",
	"Jan 2, 2006",
}

var publishedMetaNames = map[string]bool{
	"pubdate":                true,
	"publishdate":            true,
	"publish-date":           true,
	"publish_date":           true,
	"datepublished":          true,
	"date":                   true,
	"dc.date.issued":         true,
	"dcterms.date":           true,
	"article:published_time": true,
}

// extractPublishedAt pulls a publication date out of HTML metadata. The
// result is shadow-only evidence metadata: callers record it but must not
// let it change confidence, blocking or ranking until an enforcement path
// is approved separately.
func extractPublishedAt(content string, now time.Time) (time.Time, bool) {
	var (
		best         time.Time
		bestPriority = 0
		haveBest     bool
	)
	considerTime := func(parsed time.Time, priority int) {
		if haveBest && priority >= bestPriority {
			return
		}
		best, bestPriority, haveBest = parsed, priority, true
	}
	consider := func(raw string, priority int) {
		if haveBest && priority >= bestPriority {
			return
		}
		parsed, ok := parsePublishedValue(raw, now)
		if !ok {
			return
		}
		considerTime(parsed, priority)
	}

	z := html.NewTokenizer(strings.NewReader(content))
	inScript := false
	scriptIsLD := false
	scriptTruncated := false
	var scriptBuf strings.Builder
	for {
		tokenType := z.Next()
		if tokenType == html.ErrorToken {
			break
		}
		switch tokenType {
		case html.StartTagToken, html.SelfClosingTagToken:
			token := z.Token()
			tag := strings.ToLower(token.Data)
			switch tag {
			case "script":
				if tokenType == html.SelfClosingTagToken {
					break
				}
				inScript = true
				scriptIsLD = false
				scriptTruncated = false
				scriptBuf.Reset()
				scriptType := ""
				for _, attr := range token.Attr {
					if strings.ToLower(attr.Key) == "type" {
						scriptType = strings.ToLower(strings.TrimSpace(attr.Val))
						break
					}
				}
				if base, _, _ := strings.Cut(scriptType, ";"); strings.TrimSpace(base) == "application/ld+json" {
					scriptIsLD = true
				}
			case "meta":
				considerMetaAttrs(token.Attr, consider)
			case "time":
				if datetime := attrValue(token.Attr, "datetime"); datetime != "" {
					consider(datetime, publishedPriorityTime)
				}
			}
		case html.TextToken:
			if inScript && scriptIsLD && !scriptTruncated {
				remaining := maxPublishedScriptBytes - scriptBuf.Len()
				if remaining <= 0 {
					scriptTruncated = true
				} else {
					data := z.Token().Data
					if len(data) > remaining {
						data = data[:remaining]
						scriptTruncated = true
					}
					_, _ = scriptBuf.WriteString(data)
				}
			}
		case html.EndTagToken:
			if strings.ToLower(z.Token().Data) == "script" {
				if inScript && scriptIsLD && !scriptTruncated {
					if parsed, ok := jsonLDDatePublished(scriptBuf.String(), now); ok {
						considerTime(parsed, publishedPriorityJSONLD)
					}
				}
				inScript = false
				scriptIsLD = false
				scriptTruncated = false
				scriptBuf.Reset()
			}
		}
	}
	return best, haveBest
}

func considerMetaAttrs(attrs []html.Attribute, consider func(string, int)) {
	content := attrValue(attrs, "content")
	if content == "" {
		return
	}
	if property := strings.ToLower(attrValue(attrs, "property")); property == "article:published_time" {
		consider(content, publishedPriorityMetaProp)
		return
	}
	if itemprop := strings.ToLower(attrValue(attrs, "itemprop")); itemprop == "datepublished" {
		consider(content, publishedPriorityMetaName)
		return
	}
	if name := strings.ToLower(attrValue(attrs, "name")); publishedMetaNames[name] {
		consider(content, publishedPriorityMetaName)
	}
}

func attrValue(attrs []html.Attribute, key string) string {
	for _, attr := range attrs {
		if strings.ToLower(attr.Key) == key {
			return strings.TrimSpace(attr.Val)
		}
	}
	return ""
}

func jsonLDDatePublished(raw string, now time.Time) (time.Time, bool) {
	var doc any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &doc); err != nil {
		return time.Time{}, false
	}
	return findDatePublished(doc, now)
}

func findDatePublished(value any, now time.Time) (time.Time, bool) {
	switch typed := value.(type) {
	case map[string]any:
		if raw, ok := typed["datePublished"].(string); ok {
			if parsed, ok := parsePublishedValue(raw, now); ok {
				return parsed, true
			}
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if key == "datePublished" {
				continue
			}
			if parsed, ok := findDatePublished(typed[key], now); ok {
				return parsed, true
			}
		}
	case []any:
		for _, item := range typed {
			if parsed, ok := findDatePublished(item, now); ok {
				return parsed, true
			}
		}
	}
	return time.Time{}, false
}

func parsePublishedValue(raw string, now time.Time) (time.Time, bool) {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, `"'`)
	if value == "" {
		return time.Time{}, false
	}
	for _, layout := range publishedLayouts {
		parsed, err := time.Parse(layout, value)
		if err != nil {
			continue
		}
		parsed = parsed.UTC()
		if parsed.Year() < minPublishedYear || parsed.After(now.Add(publishedFutureSkew)) {
			return time.Time{}, false
		}
		return parsed, true
	}
	return time.Time{}, false
}
