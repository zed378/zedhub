package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"regexp"
	"strings"
)

// The order of the sidebar and of the links at the end of each page.
var docGroups = []struct {
	en, id string
	pages  []string
}{
	{"Start", "Mulai", []string{"index", "quickstart", "self-hosting"}},
	{"Concepts", "Konsep", []string{"concepts", "access-rules", "security"}},
	{"Guides", "Panduan", []string{"devices", "dns", "routing", "console", "operations"}},
	{"Reference", "Referensi", []string{"cli", "configuration", "api"}},
	{"Project", "Proyek", []string{"status", "evidence"}},
}

// Each language has the same pages below its own folder.
var docLanguages = []struct{ code, folder, prefix string }{{"en", "docs/en/", ""}, {"id", "docs/id/", "/id"}}

var (
	docSource  = regexp.MustCompile(`^<!-- source: (\S+) -->\n`)
	docTitle   = regexp.MustCompile(`<h1>([^<]+)</h1>`)
	docLead    = regexp.MustCompile(`(?s)<p class="lead">(.*?)</p>`)
	docHeading = regexp.MustCompile(`<h2 id="([a-z0-9-]+)">([^<]+)</h2>`)
	docTag     = regexp.MustCompile(`<[^>]+>`)
	docSpace   = regexp.MustCompile(`\s+`)
)

type docLink struct {
	URL, Title string
	Current    bool
}

type docGroup struct {
	Title string
	Pages []docLink
}

type docPage struct {
	Lang, Title, Description, Source string
	URL, OtherURL, EnURL, IDURL      string
	Home, DocsHome, SearchURL        string
	Groups                           []docGroup
	Sections                         []docLink
	Previous, Next                   *docLink
	body                             string
	*facts
}

type docEntry struct {
	Page    string `json:"p"`
	Heading string `json:"h"`
	URL     string `json:"u"`
	Text    string `json:"t"`
}

func docURL(slug string) string {
	if slug == "index" {
		return "/docs/"
	}
	return "/docs/" + slug + "/"
}

func plainText(fragment string) string {
	return strings.TrimSpace(docSpace.ReplaceAllString(html.UnescapeString(docTag.ReplaceAllString(fragment, " ")), " "))
}

// readDoc takes the title, the description and the sections out of a page, so that they have one home.
func readDoc(files fs.FS, name string) (*docPage, error) {
	raw, err := fs.ReadFile(files, name)
	if err != nil {
		return nil, err
	}
	body := strings.ReplaceAll(string(raw), "\r\n", "\n")
	source, title, lead := docSource.FindStringSubmatch(body), docTitle.FindStringSubmatch(body), docLead.FindStringSubmatch(body)
	if source == nil || title == nil || lead == nil {
		return nil, fmt.Errorf("%s needs a source, a title and a lead", name)
	}
	p := &docPage{Title: plainText(title[1]), Description: plainText(lead[1]), Source: source[1], body: strings.TrimPrefix(body, source[0])}
	for _, h := range docHeading.FindAllStringSubmatch(body, -1) {
		p.Sections = append(p.Sections, docLink{URL: "#" + h[1], Title: plainText(h[2])})
	}
	return p, nil
}

// docIndex cuts a page at its headings for the search.
func docIndex(p *docPage) []docEntry {
	entry := func(heading, anchor, part string) docEntry {
		return docEntry{Page: p.Title, Heading: heading, URL: p.URL + anchor, Text: plainText(part)}
	}
	marks := docHeading.FindAllStringSubmatchIndex(p.body, -1)
	first := len(p.body)
	if len(marks) > 0 {
		first = marks[0][0]
	}
	all := []docEntry{entry("", "", docTitle.ReplaceAllString(p.body[:first], ""))}
	for i, m := range marks {
		end := len(p.body)
		if i+1 < len(marks) {
			end = marks[i+1][0]
		}
		all = append(all, entry(plainText(p.body[m[4]:m[5]]), "#"+p.body[m[2]:m[3]], p.body[m[1]:end]))
	}
	return all
}

// loadDocs builds the documentation pages and the search index of each language.
func loadDocs(files fs.FS) (map[string][]byte, error) {
	out := make(map[string][]byte)
	for i, lang := range docLanguages {
		layout, err := template.ParseFS(files, "docs/layout."+lang.code+".html", "docs/layout.html")
		if err != nil {
			return nil, err
		}
		known, err := loadFacts(files, lang.code)
		if err != nil {
			return nil, err
		}
		var pages []*docPage
		for _, g := range docGroups {
			for _, slug := range g.pages {
				p, err := readDoc(files, lang.folder+slug+".html")
				if err != nil {
					return nil, err
				}
				url := docURL(slug)
				p.Lang, p.URL, p.OtherURL, p.EnURL, p.IDURL = lang.code, lang.prefix+url, docLanguages[1-i].prefix+url, url, "/id"+url
				p.Home, p.DocsHome, p.SearchURL = lang.prefix+"/", lang.prefix+"/docs/", lang.prefix+"/docs/search.js"
				p.facts = known
				pages = append(pages, p)
			}
		}
		written, err := fs.ReadDir(files, strings.TrimSuffix(lang.folder, "/"))
		if err != nil {
			return nil, err
		}
		if len(written) != len(pages) {
			return nil, errors.New("a documentation page is not in the sidebar")
		}
		var index []docEntry
		for n, p := range pages {
			if n > 0 {
				p.Previous = &docLink{URL: pages[n-1].URL, Title: pages[n-1].Title}
			}
			if n+1 < len(pages) {
				p.Next = &docLink{URL: pages[n+1].URL, Title: pages[n+1].Title}
			}
			next := 0
			for _, g := range docGroups {
				title := g.en
				if lang.code == "id" {
					title = g.id
				}
				group := docGroup{Title: title}
				for range g.pages {
					group.Pages = append(group.Pages, docLink{URL: pages[next].URL, Title: pages[next].Title, Current: next == n})
					next++
				}
				p.Groups = append(p.Groups, group)
			}
			page, err := layout.Clone()
			if err != nil {
				return nil, err
			}
			if _, err := page.New("body").Parse(p.body); err != nil {
				return nil, err
			}
			var b bytes.Buffer
			if err := page.ExecuteTemplate(&b, "layout.html", p); err != nil {
				return nil, err
			}
			out[p.URL] = bytes.Clone(b.Bytes())
			// The search reads the finished text, because a page can show lists from site/content.
			b.Reset()
			if err := page.ExecuteTemplate(&b, "body", p); err != nil {
				return nil, err
			}
			p.body = b.String()
			index = append(index, docIndex(p)...)
		}
		data, err := json.Marshal(index)
		if err != nil {
			return nil, err
		}
		out[lang.prefix+"/docs/search.js"] = append(append([]byte("window.zedhubDocs="), data...), ';')
	}
	return out, nil
}
