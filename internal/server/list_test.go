package server

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RaoH37/rvault/internal/store"
)

func names(list []store.Credential) []string {
	out := make([]string, len(list))
	for i, c := range list {
		out[i] = c.Name
	}
	return out
}

func TestFilterAndSort(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	list := []store.Credential{
		{ID: 1, Name: "gamma", Description: "Mail server", Format: store.FormatJSON, UpdatedAt: t0.Add(2 * time.Hour)},
		{ID: 2, Name: "Alpha", Description: "Database", Format: store.FormatYAML, UpdatedAt: t0},
		{ID: 3, Name: "beta", Description: "mail relay", Format: store.FormatJSON, UpdatedAt: t0.Add(time.Hour)},
	}
	orig := slices.Clone(list)

	tests := []struct {
		query string
		want  []string
	}{
		{"", []string{"Alpha", "beta", "gamma"}},
		{"q=MAIL", []string{"beta", "gamma"}},
		{"q=mail+relay", []string{"beta"}},
		{"q=yaml", []string{"Alpha"}},
		{"q=3", []string{"beta"}},
		{"q=nothing", []string{}},
		{"sort=name&dir=desc", []string{"gamma", "beta", "Alpha"}},
		{"sort=id", []string{"gamma", "Alpha", "beta"}},
		{"sort=id&dir=desc", []string{"beta", "Alpha", "gamma"}},
		{"sort=updated", []string{"gamma", "beta", "Alpha"}}, // newest first by default
		{"sort=updated&dir=asc", []string{"Alpha", "beta", "gamma"}},
		{"sort=format", []string{"beta", "gamma", "Alpha"}}, // ties broken by name
		{"sort=format&dir=desc", []string{"Alpha", "beta", "gamma"}},
		{"sort=bogus&dir=sideways", []string{"Alpha", "beta", "gamma"}},
		{"q=mail&sort=updated", []string{"gamma", "beta"}},
	}
	for _, tt := range tests {
		v, err := url.ParseQuery(tt.query)
		if err != nil {
			t.Fatal(err)
		}
		if got := names(credentialList.filterAndSort(list, credentialList.parse(v))); !slices.Equal(got, tt.want) {
			t.Errorf("%q: got %v, want %v", tt.query, got, tt.want)
		}
	}
	if !slices.EqualFunc(list, orig, func(a, b store.Credential) bool { return a.ID == b.ID }) {
		t.Error("input list was reordered")
	}
}

func TestParseListParams(t *testing.T) {
	long := strings.Repeat("é", maxQueryLen) // 2 bytes per rune: cut mid-rune
	p := credentialList.parse(url.Values{"q": {long}})
	if len(p.Query) > maxQueryLen || !strings.HasPrefix(long, p.Query) || len(p.Query) < maxQueryLen-1 {
		t.Errorf("query not truncated on a rune boundary: %d bytes", len(p.Query))
	}
	p = credentialList.parse(url.Values{"q": {"  a\xffb  "}})
	if p.Query != "ab" {
		t.Errorf("invalid UTF-8 not dropped: %q", p.Query)
	}

	for in, want := range map[string]int{"": 1, "0": 1, "-4": 1, "x": 1, "2": 2, "99999999999999999999999": 1} {
		if got := credentialList.parse(url.Values{"page": {in}}).Page; got != want {
			t.Errorf("page %q: got %d, want %d", in, got, want)
		}
	}

	for _, tt := range []struct {
		p    listParams
		want string
	}{
		{listParams{Sort: "name", Page: 1}, "/admin"},
		{listParams{Sort: "name", Desc: true, Page: 1}, "/admin?dir=desc&sort=name"},
		{listParams{Query: "a&b", Sort: "updated", Desc: true, Page: 1}, "/admin?dir=desc&q=a%26b&sort=updated"},
		{listParams{Sort: "name", Page: 3}, "/admin?page=3"},
	} {
		if got := credentialList.url(tt.p); got != tt.want {
			t.Errorf("url(%+v) = %q, want %q", tt.p, got, tt.want)
		}
		if back := credentialList.parse(mustQuery(t, credentialList.url(tt.p))); back != tt.p {
			t.Errorf("round trip of %+v gave %+v", tt.p, back)
		}
	}
}

func mustQuery(t *testing.T, u string) url.Values {
	t.Helper()
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query()
}

func TestAdminListSearchAndSort(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	ctx := context.Background()
	for _, name := range []string{"zeta", "alpha", "<b>mid"} {
		if err := st.Create(ctx, &store.Credential{Name: name, Format: store.FormatTXT, Content: "x"}); err != nil {
			t.Fatal(err)
		}
	}

	rec := do(t, h, "GET", "/admin?sort=name&dir=desc", "", cookie...)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("list: %d", rec.Code)
	}
	if !strings.Contains(body, `<div class="toolbar">
<a class="btn primary" href="/admin/new">`) {
		t.Error("no New button before the search bar")
	}
	if body := do(t, h, "GET", "/admin/keys", "", cookie...).Body.String(); strings.Contains(body, `href="/admin/new"`) {
		t.Error("New button still in the header of other pages")
	}
	if z, a := strings.Index(body, ">zeta<"), strings.Index(body, ">alpha<"); z < 0 || a < 0 || z > a {
		t.Error("not sorted by name descending")
	}
	if !strings.Contains(body, `aria-sort="descending"`) || !strings.Contains(body, `href="/admin"`) {
		t.Error("active column header does not link to the opposite order")
	}

	rec = do(t, h, "GET", "/admin?q=%3Cb%3E", "", cookie...)
	body = rec.Body.String()
	if strings.Contains(body, ">zeta<") || !strings.Contains(body, "&lt;b&gt;mid") || !strings.Contains(body, "1 of 3 credentials") {
		t.Error("search did not filter, escape or count results")
	}
	if strings.Contains(body, "<b>") {
		t.Error("query or name is not HTML-escaped")
	}

	rec = do(t, h, "GET", "/admin?q=%22%3E%3Cscript%3E", "", cookie...)
	body = rec.Body.String()
	if !strings.Contains(body, "No credentials match") || strings.Contains(body, "<script>") {
		t.Error("empty result not reported or query not escaped")
	}
}

// numbered returns n credentials named c001, c002...
func numbered(n int) []store.Credential {
	list := make([]store.Credential, n)
	for i := range list {
		list[i] = store.Credential{ID: int64(i + 1), Name: fmt.Sprintf("c%03d", i+1), Format: store.FormatTXT}
	}
	return list
}

func TestBuildListPagination(t *testing.T) {
	list := numbered(2*listPageSize + 7) // 3 pages: 50, 50, 7

	for _, tt := range []struct {
		page, wantPage int
		first, last    string
	}{
		{1, 1, "c001", "c050"},
		{2, 2, "c051", "c100"},
		{3, 3, "c101", "c107"},
		{99, 3, "c101", "c107"}, // clamped to the last page
	} {
		got, v := credentialList.build(list, listParams{Sort: "name", Page: tt.page})
		if v.Params.Page != tt.wantPage || v.Pages != 3 || got[0].Name != tt.first || got[len(got)-1].Name != tt.last {
			t.Errorf("page %d: got page %d/%d, %s..%s", tt.page, v.Params.Page, v.Pages, got[0].Name, got[len(got)-1].Name)
		}
	}

	_, v := credentialList.build(list, listParams{Sort: "name", Page: 2})
	if v.Summary != "51–100 of 107 credentials" {
		t.Errorf("summary: %q", v.Summary)
	}
	if v.PrevHref != "/admin" || v.NextHref != "/admin?page=3" {
		t.Errorf("prev/next: %q %q", v.PrevHref, v.NextHref)
	}

	// Sorting links and the search keep the query but go back to page 1.
	_, v = credentialList.build(list, listParams{Query: "c", Sort: "id", Desc: true, Page: 2})
	if v.NextHref != "/admin?dir=desc&page=3&q=c&sort=id" {
		t.Errorf("next keeps search and sort: %q", v.NextHref)
	}
	for _, c := range v.Columns {
		if strings.Contains(c.Href, "page=") {
			t.Errorf("sort link %q keeps the page", c.Href)
		}
	}
	if v.Summary != "51–100 of 107 matches (107 credentials in total)" {
		t.Errorf("summary with search: %q", v.Summary)
	}

	// A single page has no pagination bar.
	_, v = credentialList.build(numbered(listPageSize), listParams{Sort: "name", Page: 1})
	if v.Pages != 1 || v.PageLinks != nil || v.PrevHref != "" || v.NextHref != "" || v.Summary != "50 credentials" {
		t.Errorf("single page: %+v", v)
	}
	// No result at all.
	got, v := credentialList.build(nil, listParams{Sort: "name", Page: 5})
	if len(got) != 0 || v.Pages != 1 || v.Params.Page != 1 || v.From != 0 {
		t.Errorf("empty list: %d items, %+v", len(got), v)
	}
}

func TestPageLinks(t *testing.T) {
	render := func(links []pageLink) string {
		var b strings.Builder
		for _, l := range links {
			switch {
			case l.Gap:
				b.WriteString(" …")
			case l.Current:
				fmt.Fprintf(&b, " [%d]", l.Num)
			default:
				fmt.Fprintf(&b, " %d", l.Num)
			}
		}
		return strings.TrimSpace(b.String())
	}
	list := numbered(20 * listPageSize)
	for page, want := range map[int]string{
		1:  "[1] 2 3 … 20",
		4:  "1 2 3 [4] 5 6 … 20",
		10: "1 … 8 9 [10] 11 12 … 20",
		20: "1 … 18 19 [20]",
	} {
		_, v := credentialList.build(list, listParams{Sort: "name", Page: page})
		if got := render(v.PageLinks); got != want {
			t.Errorf("page %d: %q, want %q", page, got, want)
		}
	}
}

func TestAdminListPagination(t *testing.T) {
	h, st, cookie := newAdminHandler(t)
	ctx := context.Background()
	for _, c := range numbered(listPageSize + 1) {
		if err := st.Create(ctx, &store.Credential{Name: c.Name, Format: store.FormatTXT, Content: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	body := do(t, h, "GET", "/admin", "", cookie...).Body.String()
	if !strings.Contains(body, ">c050<") || strings.Contains(body, ">c051<") || !strings.Contains(body, `href="/admin?page=2"`) {
		t.Error("first page: wrong rows or no link to page 2")
	}
	body = do(t, h, "GET", "/admin?page=2", "", cookie...).Body.String()
	if !strings.Contains(body, ">c051<") || strings.Contains(body, ">c050<") || !strings.Contains(body, `aria-current="page">2<`) {
		t.Error("second page: wrong rows or current page not marked")
	}
}
