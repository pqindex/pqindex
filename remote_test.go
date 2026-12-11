package main

import "testing"

func TestRemoteTarget(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://github.com/odoo/odoo", "https://github.com/odoo/odoo"},
		{"https://github.com/odoo/odoo/", "https://github.com/odoo/odoo"},
		{"http://github.com/odoo/odoo", "https://github.com/odoo/odoo"},
		{"github.com/odoo/odoo", "https://github.com/odoo/odoo"},
		{"gitlab.com/group/sub/repo", "https://gitlab.com/group/sub/repo"},
		{"git@github.com:odoo/odoo.git", "git@github.com:odoo/odoo.git"},
		{"ssh://git@gitlab.com/group/repo.git", "ssh://git@gitlab.com/group/repo.git"},
		{".", ""},
		{"testdata", ""}, // an existing folder is a folder
		{"some/local/path", ""},
		{"-uhttps://evil", ""},
		{"ext::sh -c touch% /tmp/x", ""},
		{"file:///etc", ""},
	}
	for _, c := range cases {
		got, ok := remoteTarget(c.in)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("remoteTarget(%q) = %q, %v; want %q", c.in, got, ok, c.want)
		}
	}
}

func TestRepoName(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/odoo/odoo":  "odoo",
		"git@github.com:odoo/odoo.git":  "odoo",
		"https://gitlab.com/a/b/c.git/": "c",
		"https://example.com/..":        "repo",
	} {
		if got := repoName(in); got != want {
			t.Errorf("repoName(%q) = %q; want %q", in, got, want)
		}
	}
}
