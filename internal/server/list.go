package server

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/RaoH37/rvault/internal/store"
)

// listPageSize is the number of credentials per page of the list.
const listPageSize = 50

// maxQueryLen bounds the search query, in bytes, so that a crafted URL
// cannot make filtering expensive.
const maxQueryLen = 256

// sortKey is a column the credential list can be sorted by.
type sortKey string

const (
	sortID      sortKey = "id"
	sortName    sortKey = "name"
	sortFormat  sortKey = "format"
	sortUpdated sortKey = "updated"
)

// defaultDesc tells, for each sortable column, whether its first click sorts
// in descending order: the most recently updated first is the useful view.
var defaultDesc = map[sortKey]bool{
	sortID:      false,
	sortName:    false,
	sortFormat:  false,
	sortUpdated: true,
}

// listParams are the search, sort and page settings of the credential list,
// read from the query string. Invalid values fall back to the defaults.
type listParams struct {
	Query string
	Sort  sortKey
	Desc  bool
	// Page is 1-based; it may exceed the page count, which paginate clamps.
	Page int
}

func parseListParams(v url.Values) listParams {
	q := v.Get("q")
	if len(q) > maxQueryLen {
		q = q[:maxQueryLen]
	}
	// Drop invalid UTF-8, including a rune cut in half by the truncation.
	p := listParams{Query: strings.TrimSpace(strings.ToValidUTF8(q, "")), Sort: sortName, Page: 1}
	if n, err := strconv.Atoi(v.Get("page")); err == nil && n > 1 {
		p.Page = n
	}
	if k := sortKey(v.Get("sort")); k != "" {
		if _, ok := defaultDesc[k]; ok {
			p.Sort = k
		}
	}
	switch v.Get("dir") {
	case "asc":
		p.Desc = false
	case "desc":
		p.Desc = true
	default:
		p.Desc = defaultDesc[p.Sort]
	}
	return p
}

// url returns the list URL for p, omitting default values.
func (p listParams) url() string {
	v := url.Values{}
	if p.Query != "" {
		v.Set("q", p.Query)
	}
	if p.Sort != sortName || p.Desc {
		v.Set("sort", string(p.Sort))
		v.Set("dir", map[bool]string{false: "asc", true: "desc"}[p.Desc])
	}
	if p.Page > 1 {
		v.Set("page", strconv.Itoa(p.Page))
	}
	if len(v) == 0 {
		return "/admin"
	}
	return "/admin?" + v.Encode()
}

// matches reports whether c contains every whitespace-separated term of
// query, case-insensitively, in its name, description, format or ID.
func matches(c *store.Credential, terms []string) bool {
	hay := strings.ToLower(strings.Join([]string{
		strconv.FormatInt(c.ID, 10), c.Name, c.Description, string(c.Format),
	}, "\x00"))
	for _, t := range terms {
		if !strings.Contains(hay, t) {
			return false
		}
	}
	return true
}

// filterAndSort returns the credentials of list matching p, in p's order.
// list is not modified.
func filterAndSort(list []store.Credential, p listParams) []store.Credential {
	terms := strings.Fields(strings.ToLower(p.Query))
	out := make([]store.Credential, 0, len(list))
	for i := range list {
		if matches(&list[i], terms) {
			out = append(out, list[i])
		}
	}
	byName := func(a, b store.Credential) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.ID, b.ID))
	}
	var primary func(a, b store.Credential) int
	switch p.Sort {
	case sortID:
		primary = func(a, b store.Credential) int { return cmp.Compare(a.ID, b.ID) }
	case sortFormat:
		primary = func(a, b store.Credential) int { return cmp.Compare(a.Format, b.Format) }
	case sortUpdated:
		primary = func(a, b store.Credential) int { return a.UpdatedAt.Compare(b.UpdatedAt) }
	default:
		primary = byName
	}
	slices.SortStableFunc(out, func(a, b store.Credential) int {
		c := primary(a, b)
		if p.Desc {
			c = -c
		}
		// Ties are always broken by name, ascending, for a stable display.
		return cmp.Or(c, byName(a, b))
	})
	return out
}

// listColumn is a header cell of the credential list.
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

// listView is what the list template needs beyond the credentials.
type listView struct {
	Params  listParams // Page is clamped to [1, Pages]
	Total   int        // credentials in the store, before filtering
	Matched int        // credentials matching the search
	Pages   int        // at least 1
	// From and To are the 1-based positions, among the matching
	// credentials, of the first and last ones shown.
	From, To int
	Summary  string
	Columns  []listColumn
	// PrevHref and NextHref are empty on the first and last pages.
	PrevHref, NextHref string
	PageLinks          []pageLink // empty when there is a single page
}

// buildList filters, sorts and paginates list according to p and returns
// the credentials of the requested page with the view state.
func buildList(list []store.Credential, p listParams) ([]store.Credential, *listView) {
	matched := filterAndSort(list, p)
	v := &listView{Params: p, Total: len(list), Matched: len(matched)}
	v.Pages = max(1, (len(matched)+listPageSize-1)/listPageSize)
	v.Params.Page = min(max(p.Page, 1), v.Pages)
	start := (v.Params.Page - 1) * listPageSize
	end := min(start+listPageSize, len(matched))
	page := matched[start:end]
	if len(page) > 0 {
		v.From, v.To = start+1, end
	}
	v.Summary = v.summary()
	v.Columns = v.columns()
	v.pagination()
	return page, v
}

// plural returns n followed by one or many, depending on n.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// summary describes what is shown, e.g. "51–100 of 342 credentials".
func (v *listView) summary() string {
	rng := ""
	if v.Pages > 1 {
		rng = fmt.Sprintf("%d–%d of ", v.From, v.To)
	}
	if v.Params.Query == "" {
		return rng + plural(v.Matched, "credential", "credentials")
	}
	if v.Pages > 1 {
		return fmt.Sprintf("%s%s (%s in total)", rng, plural(v.Matched, "match", "matches"), plural(v.Total, "credential", "credentials"))
	}
	return fmt.Sprintf("%d of %s", v.Matched, plural(v.Total, "credential", "credentials"))
}

// columns returns the header cells. Sorting links keep the search and go
// back to the first page.
func (v *listView) columns() []listColumn {
	p := v.Params
	col := func(label string, k sortKey, hide bool) listColumn {
		c := listColumn{Label: label, HideSmall: hide}
		if k == "" {
			return c
		}
		next := listParams{Query: p.Query, Sort: k, Desc: defaultDesc[k]}
		if p.Sort == k {
			next.Desc = !p.Desc
			c.AriaSort = map[bool]string{false: "ascending", true: "descending"}[p.Desc]
		}
		c.Href = next.url()
		return c
	}
	return []listColumn{
		col("ID", sortID, false),
		col("Name", sortName, false),
		col("Format", sortFormat, false),
		col("Description", "", true),
		col("Updated", sortUpdated, true),
		col("API", "", true),
	}
}

// pageWindow is the number of pages shown on each side of the current one;
// the first and last pages are always shown.
const pageWindow = 2

// pagination fills the previous/next links and the page numbers, keeping
// the search and sort.
func (v *listView) pagination() {
	if v.Pages <= 1 {
		return
	}
	href := func(n int) string {
		p := v.Params
		p.Page = n
		return p.url()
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
