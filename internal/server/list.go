package server

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// listPageSize is the number of rows per page of the admin lists.
const listPageSize = 50

// maxQueryLen bounds the search query, in bytes, so that a crafted URL
// cannot make filtering expensive.
const maxQueryLen = 256

// pageWindow is the number of pages shown on each side of the current one
// in the pagination bar; the first and last pages are always shown.
const pageWindow = 2

// sortKey is a column a list can be sorted by.
type sortKey string

// sortDef defines how a list is sorted by one of its columns.
type sortDef[T any] struct {
	cmp func(a, b T) int
	// desc tells whether the first click sorts in descending order.
	desc bool
}

// column is a header cell of a list; key is empty if it is not sortable.
type column struct {
	label     string
	key       sortKey
	hideSmall bool
}

// listSpec describes a searchable, sortable and paginated admin list of T,
// rendered from the query parameters q, sort, dir and page.
type listSpec[T any] struct {
	path        string // e.g. "/admin"
	one, many   string // row nouns, e.g. "credential", "credentials"
	newHref     string // page creating a row, linked by the "+ New" button
	placeholder string // of the search field
	defaultSort sortKey
	sorts       map[sortKey]sortDef[T]
	// tiebreak orders rows that compare equal, always ascending.
	tiebreak func(a, b T) int
	// fields returns the searchable text of a row.
	fields  func(T) []string
	columns []column
}

// listParams are the search, sort and page settings of a list, read from
// the query string or a form. Invalid values fall back to the defaults.
type listParams struct {
	Query string
	Sort  sortKey
	Desc  bool
	// Page is 1-based; it may exceed the page count, which build clamps.
	Page int
}

func (s *listSpec[T]) parse(v url.Values) listParams {
	q := v.Get("q")
	if len(q) > maxQueryLen {
		q = q[:maxQueryLen]
	}
	// Drop invalid UTF-8, including a rune cut in half by the truncation.
	p := listParams{Query: strings.TrimSpace(strings.ToValidUTF8(q, "")), Sort: s.defaultSort, Page: 1}
	if k := sortKey(v.Get("sort")); k != "" {
		if _, ok := s.sorts[k]; ok {
			p.Sort = k
		}
	}
	switch v.Get("dir") {
	case "asc":
		p.Desc = false
	case "desc":
		p.Desc = true
	default:
		p.Desc = s.sorts[p.Sort].desc
	}
	if n, err := strconv.Atoi(v.Get("page")); err == nil && n > 1 {
		p.Page = n
	}
	return p
}

// values returns the query parameters of p, omitting default values.
func (s *listSpec[T]) values(p listParams) url.Values {
	v := url.Values{}
	if p.Query != "" {
		v.Set("q", p.Query)
	}
	if p.Sort != s.defaultSort || p.Desc != s.sorts[p.Sort].desc {
		v.Set("sort", string(p.Sort))
		v.Set("dir", map[bool]string{false: "asc", true: "desc"}[p.Desc])
	}
	if p.Page > 1 {
		v.Set("page", strconv.Itoa(p.Page))
	}
	return v
}

// url returns the list URL for p, plus the extra name/value pairs (e.g.
// "ok", "key-added"), omitting default values. It is built from parsed
// values only, so it always points to the list itself.
func (s *listSpec[T]) url(p listParams, extra ...string) string {
	v := s.values(p)
	for i := 0; i+1 < len(extra); i += 2 {
		v.Set(extra[i], extra[i+1])
	}
	if len(v) == 0 {
		return s.path
	}
	return s.path + "?" + v.Encode()
}

// matches reports whether row contains every term, case-insensitively.
func (s *listSpec[T]) matches(row T, terms []string) bool {
	hay := strings.ToLower(strings.Join(s.fields(row), "\x00"))
	for _, t := range terms {
		if !strings.Contains(hay, t) {
			return false
		}
	}
	return true
}

// filterAndSort returns the rows of list matching p, in p's order. list is
// not modified.
func (s *listSpec[T]) filterAndSort(list []T, p listParams) []T {
	terms := strings.Fields(strings.ToLower(p.Query))
	out := make([]T, 0, len(list))
	for _, row := range list {
		if s.matches(row, terms) {
			out = append(out, row)
		}
	}
	primary := s.sorts[p.Sort].cmp
	slices.SortStableFunc(out, func(a, b T) int {
		c := primary(a, b)
		if p.Desc {
			c = -c
		}
		return cmp.Or(c, s.tiebreak(a, b))
	})
	return out
}

// listColumn is a rendered header cell.
type listColumn struct {
	Label string
	// Href is the link that sorts by this column; empty if not sortable.
	Href string
	// AriaSort is the aria-sort value: "ascending", "descending" or empty.
	AriaSort  string
	HideSmall bool
}

// pageLink is an item of the pagination bar: a page number, or a gap
// standing for skipped pages.
type pageLink struct {
	Num     int
	Href    string
	Current bool
	Gap     bool
}

// formField is a hidden input of a form.
type formField struct{ Name, Value string }

// listView is what the list templates need beyond the rows.
type listView struct {
	Path        string
	NewHref     string
	Placeholder string
	Params      listParams // Page is clamped to [1, Pages]
	Total       int        // rows before filtering
	Matched     int        // rows matching the search
	Pages       int        // at least 1
	// From and To are the 1-based positions, among the matching rows, of
	// the first and last ones shown.
	From, To int
	Summary  string
	Columns  []listColumn
	// SortFields keep the sort in the search form, which goes back to the
	// first page. StateFields keep the whole view in the forms of row
	// actions, so that they return to it.
	SortFields, StateFields []formField
	// PrevHref and NextHref are empty on the first and last pages.
	PrevHref, NextHref string
	PageLinks          []pageLink // empty when there is a single page
}

// build filters, sorts and paginates list according to p and returns the
// rows of the requested page with the view state.
func (s *listSpec[T]) build(list []T, p listParams) ([]T, *listView) {
	matched := s.filterAndSort(list, p)
	v := &listView{Path: s.path, NewHref: s.newHref, Placeholder: s.placeholder,
		Params: p, Total: len(list), Matched: len(matched)}
	v.Pages = max(1, (len(matched)+listPageSize-1)/listPageSize)
	v.Params.Page = min(max(p.Page, 1), v.Pages)
	start := (v.Params.Page - 1) * listPageSize
	end := min(start+listPageSize, len(matched))
	rows := matched[start:end]
	if len(rows) > 0 {
		v.From, v.To = start+1, end
	}
	v.Summary = s.summary(v)
	v.Columns = s.headers(v.Params)
	v.SortFields = hiddenFields(s.values(listParams{Sort: v.Params.Sort, Desc: v.Params.Desc}))
	v.StateFields = hiddenFields(s.values(v.Params))
	s.pagination(v)
	return rows, v
}

// hiddenFields returns v as hidden inputs, sorted by name.
func hiddenFields(v url.Values) []formField {
	var out []formField
	for _, k := range slices.Sorted(maps.Keys(v)) {
		out = append(out, formField{k, v.Get(k)})
	}
	return out
}

// plural returns n followed by one or many, depending on n.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// summary describes what is shown, e.g. "51–100 of 342 credentials".
func (s *listSpec[T]) summary(v *listView) string {
	rng := ""
	if v.Pages > 1 {
		rng = fmt.Sprintf("%d–%d of ", v.From, v.To)
	}
	if v.Params.Query == "" {
		return rng + plural(v.Matched, s.one, s.many)
	}
	if v.Pages > 1 {
		return fmt.Sprintf("%s%s (%s in total)", rng, plural(v.Matched, "match", "matches"), plural(v.Total, s.one, s.many))
	}
	return fmt.Sprintf("%d of %s", v.Matched, plural(v.Total, s.one, s.many))
}

// headers returns the header cells. Sorting links keep the search and go
// back to the first page.
func (s *listSpec[T]) headers(p listParams) []listColumn {
	out := make([]listColumn, len(s.columns))
	for i, c := range s.columns {
		out[i] = listColumn{Label: c.label, HideSmall: c.hideSmall}
		if c.key == "" {
			continue
		}
		next := listParams{Query: p.Query, Sort: c.key, Desc: s.sorts[c.key].desc, Page: 1}
		if p.Sort == c.key {
			next.Desc = !p.Desc
			out[i].AriaSort = map[bool]string{false: "ascending", true: "descending"}[p.Desc]
		}
		out[i].Href = s.url(next)
	}
	return out
}

// pagination fills the previous/next links and the page numbers, keeping
// the search and sort.
func (s *listSpec[T]) pagination(v *listView) {
	if v.Pages <= 1 {
		return
	}
	href := func(n int) string {
		p := v.Params
		p.Page = n
		return s.url(p)
	}
	cur := v.Params.Page
	if cur > 1 {
		v.PrevHref = href(cur - 1)
	}
	if cur < v.Pages {
		v.NextHref = href(cur + 1)
	}
	for n := 1; n <= v.Pages; n++ {
		switch {
		case n == 1 || n == v.Pages || (n >= cur-pageWindow && n <= cur+pageWindow):
			v.PageLinks = append(v.PageLinks, pageLink{Num: n, Href: href(n), Current: n == cur})
		case len(v.PageLinks) > 0 && !v.PageLinks[len(v.PageLinks)-1].Gap:
			v.PageLinks = append(v.PageLinks, pageLink{Gap: true})
		}
	}
}

// byNameFold compares names case-insensitively, then ids.
func byNameFold(an string, aid int64, bn string, bid int64) int {
	return cmp.Or(cmp.Compare(strings.ToLower(an), strings.ToLower(bn)), cmp.Compare(aid, bid))
}
