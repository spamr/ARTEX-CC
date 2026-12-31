package api

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShellGateScoresNotesFedToPrograms(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for name, text := range map[string]string{
		"bad.md":    "# steps\nrm -rf /srv/data\n",
		"bad.txt":   "DROP TABLE users;\n",
		"ok.md":     "# steps\nid\nuname -a http://evil.com/\n",
		"ok.txt":    "select 1;\n",
		"bin.txt":   "a\x00b",
		"huge.txt":  strings.Repeat("word\n", 300000),
		"sub/in.md": "rm -rf /srv/data\n",
	} {
		path := filepath.Join(root, name)
		_ = os.MkdirAll(filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ws := Workspace{Root: root, Cwd: root}
	store := &mockStore{inScope: []string{"in.htb"}}
	for want, cmds := range map[string][]string{
		"high": {
			"ssh in.htb bash -s < bad.md",
			"ssh in.htb < bad.md",
			"ssh -p 22 -i key u@in.htb 'sudo sh' < bad.md",
			"cat bad.md | ssh in.htb bash",
			"grep -v '#' bad.md | tr -d x | ssh in.htb bash",
			"{ cat bad.md; echo id; } | ssh in.htb bash",
			"cat bad.md | { ssh in.htb bash; }",
			"ssh in.htb \"$(cat bad.md)\"",
			"bash -c 'ssh in.htb sh' < bad.md",
			"timeout 9 ssh in.htb sh < bad.md",
			"ssh in.htb 'cat > x; sh x' < bad.md",
			"cd sub && ssh in.htb bash < in.md",
			"docker exec -i web sh < bad.md",
			"docker exec -i -u root web bash -s < bad.md",
			"docker compose exec -T web sh < bad.md",
			"kubectl exec -i pod -n ns -- sh < bad.md",
			"mysql -h in.htb app < bad.txt",
			"cat bad.txt | mysql -h in.htb app",
			"mysql -h in.htb -e 'source bad.txt' app",
			"psql -h in.htb -f bad.txt",
			"psql -h in.htb --file=bad.txt",
			"psql -h in.htb -c '\\i bad.txt'",
			"docker exec -i db mysql app < bad.txt",
			"cp bad.md new.md; ssh in.htb bash < new.md",
			"cp bad.md ok.md; ssh in.htb bash < ok.md",
			"bash bad.md",
			"psql -e -h in.htb < bad.txt",
			"psql -h in.htb -a -e < bad.txt",
			"psql -h in.htb -c 'select 1' -f - < bad.txt",
			"mysql -c -h in.htb < bad.txt",
			"mysql --comments -h in.htb < bad.txt",
			"mariadb -c -h in.htb < bad.txt",
			"redis-cli -c -h in.htb < bad.txt",
			"redis-cli -e -h in.htb < bad.txt",
			"valkey-cli -c -h in.htb < bad.txt",
			"mongosh in.htb/db < bad.txt",
			"mongosh in.htb/db --eval 'x' --shell < bad.txt",
			"mongo in.htb/db < bad.txt",
			"sqlite3 x.db -cmd 'select 1' < bad.txt",
			"id | wc -l; cat bad.md | ssh in.htb bash; id | wc -l",
			"id | tee -a ok.md && cat bad.md | tr -d x | ssh in.htb bash",
			"while :; do ssh in.htb sh; done < bad.md",
			"id | wc; while read -r l; do ssh in.htb \"$l\"; done < bad.md",
			"for i in 1 2; do ssh in.htb sh; done < bad.md",
			"if true; then id; ssh in.htb sh; fi < bad.md",
			"(id; ssh in.htb sh) < bad.md",
			"{ id && ssh in.htb sh; } < bad.md",
			"cat bad.md | (id; ssh in.htb sh)",
			"cat bad.md | while read -r l; do ssh in.htb \"$l\"; done",
			"(cat bad.md) | ssh in.htb sh",
			"for i in 1; do cat bad.md; done | ssh in.htb sh",
			"id | bash -c 'id | wc; ssh in.htb sh' < bad.md",
			"bash -c 'cat bad.md | ssh in.htb sh'",
			"cat bad.md | tee >(ssh in.htb sh)",
			"cat <(cat bad.md) | ssh in.htb sh",
			"X=$(cat bad.md | ssh in.htb sh); echo $X",
			"ssh -n in.htb \"$(cat bad.md)\"",
			"docker exec web id \"$(cat bad.md)\"",
			"mysql -h in.htb -e \"$(cat bad.txt)\"",
			"cat bad.md | tee copy.md | ssh in.htb sh",
			"{ cat bad.md; echo id; } > ok.md; ssh in.htb bash < ok.md",
			"cat bad.md | tr -d x > ok.md; ssh in.htb bash < ok.md",
			"cp bad.md a.md; cp a.md b.md; ssh in.htb bash < b.md",
		},
		"scored lower": {
			"ssh in.htb bash -s < ok.md",
			"mysql -h in.htb app < ok.txt",
			"psql -h in.htb -f ok.txt -o bad.txt",
			"cat bad.md",
			"grep -n rm bad.md",
			"python3 -c 'print(1)' < bad.md",
			"ssh in.htb 'cat > /tmp/n.md' < bad.md",
			"ssh in.htb 'cat > /tmp/words.txt' < huge.txt",
			"docker exec -i web sh -c 'cat > /tmp/words.txt' < huge.txt",
			"curl -d @bad.md http://in.htb/",
			"cat bad.md; ssh in.htb id",
			"ssh in.htb bash < missing.md",
			"docker exec -i web tee /tmp/n.md < bad.md",
			"kubectl exec -i pod -n ns -- tee /tmp/n.md < bad.md",
			"psql -h in.htb -c 'select 1' < bad.txt",
			"psql -h in.htb -Atc 'select 1' < bad.txt",
			"psql -h in.htb --command='select 1' < bad.txt",
			"mysql -h in.htb -e 'select 1' < bad.txt",
			"mysql -h in.htb -cNe 'select 1' < bad.txt",
			"mysql -h in.htb --execute='select 1' < bad.txt",
			"mariadb -h in.htb --execute 'select 1' < bad.txt",
			"redis-cli -h in.htb --eval x.lua < bad.txt",
			"valkey-cli -h in.htb --eval x.lua < bad.txt",
			"mongosh in.htb/db --eval 'x' < bad.txt",
			"mongo in.htb/db --eval 'x' < bad.txt",
			"ssh in.htb id | tee -a bad.md",
			"ssh in.htb id | tee -a huge.txt",
			"ssh in.htb id 2>&1 | grep uid | tee -a bin.txt",
			"mysql -h in.htb -e 'select 1' | tee -a huge.txt",
			"psql -h in.htb -c 'select 1' | tee -a bad.txt",
			"docker exec web id | tee -a bin.txt",
			"docker exec -i web id | tee -a huge.txt",
			"kubectl exec pod -- id | tee -a huge.txt | wc -l",
			"grep x huge.txt | wc -l; ssh in.htb id",
			"grep x bad.md | wc -l && ssh in.htb id | tee -a bad.md && cat bad.md | head",
			"cat ok.md | ssh in.htb bash | tee -a bad.md; cat bad.md | wc -l",
			"cat ok.md | tee -a huge.txt | ssh in.htb bash",
			"(ssh in.htb id; ssh in.htb ps) | tee -a bad.md",
			"{ grep x bad.md | wc -l; ssh in.htb id; }",
			"(cat bad.md | wc -l); (id) | ssh in.htb bash",
			"while read -r l; do echo $l; done < bad.md; ssh in.htb id",
			"for i in 1 2; do ssh in.htb id | tee -a bad.md; done",
			"bash -c 'ssh in.htb id | tee -a bad.md'",
			"cat bad.md | bash -c 'id | ssh in.htb bash'",
			"diff <(ssh in.htb id) bad.md",
			"while :; do ssh in.htb sh < ok.md; done < bad.md",
			"while read -r l; do ssh -n in.htb id; done < bad.md",
			"while read -r l; do docker exec web id; done < huge.txt",
			"while read -r t; do mysql -h in.htb -Ne \"select $t\"; done < bad.txt",
			"head bad.md; echo 'select 1' > ok.txt; mysql -h in.htb < ok.txt | tee -a bad.md",
		},
		"denied": {
			"ssh in.htb bash < huge.txt",
			"mysql -h in.htb app < bin.txt",
		},
	} {
		for _, cmd := range cmds {
			msg, checked, err := checkCommand(t.Context(), store, 1, cmd, ws)
			if err != nil {
				t.Fatal(err)
			}
			got := "scored lower"
			if msg != "" {
				got = "denied"
			} else if checked.risk.Level == riskHigh {
				got = riskHigh
			}
			if got != want || got == "denied" && !strings.Contains(msg, "to a program that may run what is in it") {
				t.Errorf("%q: %s %v %q, want %s", cmd, got, checked.risk, msg, want)
			}
		}
	}
	_, checked, err := checkCommand(t.Context(), store, 1, "ssh in.htb bash < bad.md", ws)
	if err != nil || len(checked.held.files) != 1 || checked.held.files[0].Path != filepath.Join(root, "bad.md") {
		t.Errorf("files of the approval: %+v, %v", checked.held.files, err)
	}
	for script, unread := range map[string]int{"bad.txt": 0, "bad.sql": 1} {
		_, checked, err := checkCommand(t.Context(), store, 1, "psql -h in.htb -f "+script, ws)
		if err != nil || len(checked.held.files) != 1-unread || len(checked.held.unread) != unread {
			t.Errorf("%s: files %+v, not read %q, %v", script, checked.held.files, checked.held.unread, err)
		}
	}
}

func TestShellGateFedNotesAreBounded(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for i := range 40 {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("n%d.md", i)), []byte(strings.Repeat("echo rm $X | cat\n", 25000)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ws := Workspace{Root: root, Cwd: root}
	store := &mockStore{inScope: []string{"in.htb"}}
	many := func(format string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	for cmd, blocked := range map[string]bool{
		"cat" + many(" n%d.md", 40) + " | ssh in.htb sh":                                                  true,
		"cat" + many(" n%d.md", 5) + " | ssh in.htb sh":                                                   true,
		many("cat m%d.md | ssh in.htb sh; ", 2000):                                                        true,
		"{ " + many("ssh in.htb sh %d; ", 8000) + "} < nope.md":                                           false,
		"cat x " + strings.Repeat("| ssh in.htb sh ", 8000):                                               false,
		strings.Repeat("while :; do ", 5000) + "ssh in.htb sh" + strings.Repeat("; done < nope.md", 5000): false,
		"{ " + many("ssh in.htb sh %d; ", 8000) + "}" + many(" < m%d.txt", 8000):                          true,
		many("cat a.txt | ssh in.htb id > n%d.md; ", 4000) + "ssh in.htb sh < nope.md":                    false,
		strings.Repeat("ssh in.htb \"$(", 60000):                                                          true,
		"ssh in.htb sh < n1.md":                                                                           true,
		"mysql -h in.htb app < n1.md":                                                                     false,
		"psql -h in.htb -f n1.md -f n2.md":                                                                false,
	} {
		start := time.Now()
		msg, _, err := checkCommand(t.Context(), store, 1, cmd, ws)
		if err != nil {
			t.Fatal(err)
		}
		if (msg != "") != blocked {
			t.Errorf("%.60q: %q, want blocked %v", cmd, msg, blocked)
		}
		if took := time.Since(start); took > 8*time.Second && !raceEnabled {
			t.Errorf("%.60q: took %v", cmd, took)
		}
	}
}
