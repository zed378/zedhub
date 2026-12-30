package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"slices"
	"time"
)

// The start page and the documentation show the state of the product and the lab result.
// Both come from site/content, so that two pages cannot tell different stories (ADR-229).
type statusFile struct {
	Checked string
	States  []struct{ ID, En, Idn, EnMeans, IdnMeans string }
	Items   []struct{ State, Claims, Evidence, En, Idn, EnText, IdnText string }
}

type natFile struct {
	Types   []string
	Relayed []string
}

type statusRow struct{ State, Label, Name, Text, Claims, Evidence string }

type stateMeaning struct{ State, Label, Means string }

// natCell names in Why the explanation that fits the pair (ADR-184).
type natCell struct {
	Relay      bool
	Label, Why string
}

type natRow struct {
	Number int
	Name   string
	Cells  []natCell
}

// facts is the content of one language.
type facts struct {
	Checked, CheckedText string
	Status               []statusRow
	States               []stateMeaning
	Nat                  []natRow
}

func pick(lang, en, id string) string {
	if lang == "id" {
		return id
	}
	return en
}

var monthsID = []string{"Januari", "Februari", "Maret", "April", "Mei", "Juni", "Juli", "Agustus", "September", "Oktober", "November", "Desember"}

func readJSON(files fs.FS, name string, to any) error {
	raw, err := fs.ReadFile(files, name)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(to); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func loadFacts(files fs.FS, lang string) (*facts, error) {
	var status statusFile
	var nat natFile
	if err := readJSON(files, "content/status.json", &status); err != nil {
		return nil, err
	}
	if err := readJSON(files, "content/nat.json", &nat); err != nil {
		return nil, err
	}
	day, err := time.Parse(time.DateOnly, status.Checked)
	if err != nil {
		return nil, err
	}
	f := &facts{Checked: status.Checked, CheckedText: day.Format("2 January 2006")}
	if lang == "id" {
		f.CheckedText = fmt.Sprintf("%d %s %d", day.Day(), monthsID[day.Month()-1], day.Year())
	}
	labels := make(map[string]string)
	for _, s := range status.States {
		labels[s.ID] = pick(lang, s.En, s.Idn)
		f.States = append(f.States, stateMeaning{s.ID, labels[s.ID], pick(lang, s.EnMeans, s.IdnMeans)})
	}
	for _, i := range status.Items {
		if labels[i.State] == "" {
			return nil, fmt.Errorf("%s has the unknown state %q", i.En, i.State)
		}
		f.Status = append(f.Status, statusRow{i.State, labels[i.State], pick(lang, i.En, i.Idn), pick(lang, i.EnText, i.IdnText), i.Claims, i.Evidence})
	}
	for r, name := range nat.Types {
		row := natRow{Number: r + 1, Name: name}
		for c := range nat.Types {
			relay := slices.Contains(nat.Relayed, fmt.Sprintf("%d-%d", r+1, c+1))
			cell := natCell{relay, pick(lang, "direct", "langsung"), "open"}
			if relay {
				cell.Label, cell.Why = "relay", "exact-port"
			} else if name == "Symmetric" || nat.Types[c] == "Symmetric" {
				cell.Why = "new-port"
			}
			row.Cells = append(row.Cells, cell)
		}
		f.Nat = append(f.Nat, row)
	}
	return f, nil
}

type homePage struct {
	Lang, URL, OtherURL, Docs string
	*facts
}

// loadHome builds the start page of each language from one template. The texts of both
// languages stand next to each other there, so a change to one shows the other.
func loadHome(files fs.FS) (map[string][]byte, error) {
	out := make(map[string][]byte)
	for i, lang := range docLanguages {
		f, err := loadFacts(files, lang.code)
		if err != nil {
			return nil, err
		}
		// The texts come from the embedded template only, never from a request.
		t := func(en, id string) template.HTML { return template.HTML(pick(lang.code, en, id)) } // #nosec G203
		page, err := template.New("index.html").Funcs(template.FuncMap{"t": t}).ParseFS(files, "home/index.html")
		if err != nil {
			return nil, err
		}
		p := homePage{Lang: lang.code, URL: lang.prefix + "/", OtherURL: docLanguages[1-i].prefix + "/", Docs: lang.prefix + "/docs/", facts: f}
		var b bytes.Buffer
		if err := page.Execute(&b, p); err != nil {
			return nil, err
		}
		out[p.URL] = b.Bytes()
	}
	return out, nil
}
