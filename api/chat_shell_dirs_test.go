package api

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// dirTree holds files of the same names in several directories, each naming
// a host after its own, and top.sh only at the top.
func dirTree(t *testing.T) string {
	t.Helper()
	files := map[string]string{
		"top.sh":       "curl http://top.htb/\n",
		"move.sh":      "cd sub\n",
		"rc.sh":        "proj() { cd nowhere; }\n",
		"plugin":       "clusters:\n- cluster:\n    server: https://k.root.htb\nusers:\n- user:\n    exec:\n      command: bash\n      args: [./only.sh]\n",
		"sub/idiom.sh": "DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\ncd \"$DIR\"\nnmap -iL only.txt\n",
		"sub/own.sh":   "cd \"$(dirname \"$0\")\"\nnmap -iL only.txt\n",
	}
	for dir, host := range map[string]string{".": "root", "sub": "sub", "sub/deep": "deep", "other": "other", "tools/a": "a"} {
		files[dir+"/scan.sh"] = "curl http://" + host + ".htb/\n"
		files[dir+"/list.txt"] = "l." + host + ".htb\n"
		files[dir+"/ssh.conf"] = "HostName c." + host + ".htb\n"
		files[dir+"/env.sh"] = "T=e." + host + ".htb\n"
		files[dir+"/kc"] = "clusters:\n- cluster:\n    server: https://k." + host + ".htb\n"
		if dir != "." {
			files[dir+"/only.sh"] = "curl http://o." + host + ".htb/\n"
			files[dir+"/only.txt"] = "o." + host + ".htb\n"
		}
	}
	return writeTree(t, files)
}

func TestShellGateLooksWhereACommandGoes(t *testing.T) {
	root := dirTree(t)
	if err := os.Symlink("sub/deep", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ cwd, cmd, want string }{
		{"", "cd sub && bash scan.sh", "root sub"},
		{"", "cd sub && bash only.sh", "o.sub"},
		{"", "cd sub; nmap -iL only.txt", "o.sub"},
		{"", "cd sub && cd deep && bash only.sh", "o.deep o.sub"},
		{"", "cd " + "ROOT/sub\nbash scan.sh", "root sub"},
		{"", "cd sub && for h in $(cat list.txt); do nmap $h; done", "l.root l.sub"},
		{"", "cd sub && while read -r h; do nmap $h; done < list.txt", "l.root l.sub"},
		{"", "cd sub && . ./env.sh && nmap $T", "e.root e.sub"},
		{"", "cd sub && ssh -F ssh.conf in.htb", "c.root c.sub in"},
		{"", "cd sub && kubectl --kubeconfig kc get pods", "k.root k.sub"},
		{"", "cd link && kubectl --kubeconfig ../kc get pods", "k.root k.sub"},
		{"", "cd link && bash ../only.sh", "o.sub"},
		{"", "bash -c 'cd sub; bash scan.sh'", "root sub"},
		{"", "D=ROOT/sub; cd $D && bash only.sh", "o.sub"},
		{"", "bash sub/own.sh", "o.sub"},
		{"", "bash sub/idiom.sh", "o.sub"},
		{"", "source move.sh && bash scan.sh", "root sub"},
		{"sub", "bash ~/scan.sh", "root sub"},

		{"", "case a in b) cd sub;; esac && bash scan.sh", "root sub"},
		{"", "cd sub && for i in 1 2; do bash scan.sh; cd ..; done", "root sub"},
		{"", "cd sub && command -- cd .. && bash scan.sh", "root sub"},
		{"", "cd sub && time -p cd .. && bash scan.sh", "root sub"},
		{"", "cd sub && $'cd' .. && bash scan.sh", "root sub"},
		{"", "cd sub && trap 'bash scan.sh' EXIT; cd ..", "root sub"},
		{"", "cd() { :; }; cd sub && bash scan.sh", "root sub"},
		{"", "cp ./*.sh sub/; cd sub && bash scan.sh", "root sub"},
		{"", "while true; do bash scan.sh; cd sub; done", "root sub"},

		{"", "env FOO=1 nmap -sC -sV -iL list.txt", "l.root"},
		{"", "source rc.sh; bash top.sh", "top"},
		{"", "clean() { cd /; }; trap clean EXIT; bash scan.sh", "root"},
		{"", "make() { cd tools/a && ls && cd ../..; }; make; bash top.sh", "top"},
		{"", "W=$PWD; cd tools/a; ls; cd $W; bash top.sh", "top"},
		{"", "for d in tools/*/; do cd \"$d\"; ls; cd ../..; done; bash top.sh", "top"},
		{"", "cd \"$(git rev-parse --show-toplevel)\" && bash scan.sh", "root"},
		{"", "case a in| x", ""},

		{"", "bash only.sh", "refused"},
		{"", "cd sub && a[0]=1 cd .. && bash scan.sh", "refused"},
		{"", "cd missing && bash only.sh", "refused"},
		{"", "cd sub && cp only.sh .. && cd .. && bash only.sh", "refused"},
		{"", "cd sub; echo ls > ../only.sh; cd ..; bash only.sh", "refused"},
		{"", "cd sub; cd ..; cd othe[r]; bash only.sh", "refused"},
		{"", "cd sub; cd ..; x=oth; cd ${x}er; bash only.sh", "refused"},
		{"", "cd sub; cd ..; cd $1; bash only.sh", "refused"},
		{"", "cd sub; cd ..; cd $(echo other); bash only.sh", "refused"},
		{"", "cd sub; cd ..; CDPATH=tools; cd a; bash only.sh", "refused"},
		{"", "cd sub; cd ..; tar xf a.tar; bash only.sh", "refused"},
		{"", "cd sub; cd ..; curl -so only.sh http://in.htb/; bash only.sh", "refused"},
		{"", "cd sub; cd ..; F=other/only.sh; cp $F .; bash only.sh", "refused"},
		{"", "cd sub; cd ..; cp other/o*.sh .; bash only.sh", "refused"},
		{"", "cd sub; cd ..; cp -r other/. .; bash only.sh", "refused"},
		{"", "cd sub; cd ..; ls > $F; bash only.sh", "refused"},
		{"", "cd sub; cd ..; ls > \"only\".sh; bash only.sh", "refused"},
		{"", "cd sub; ls > \"out.txt\" 2>&1; bash only.sh", "o.sub"},
		{"", "cd sub; make; bash only.sh", "o.sub"},
		{"", "cd $NOPE; bash scan.sh", "root"},
		{"", "(cd sub; ls); base64 -d b > only.sh; KUBECONFIG=plugin kubectl get pods", "refused"},
		{"", "(cd sub; ls); KUBECONFIG=plugin kubectl get pods", "k.root o.sub"},
	} {
		sc := newShellCommand(t.Context(), strings.ReplaceAll(c.cmd, "ROOT", root), Workspace{Root: root, Cwd: filepath.Join(root, c.cwd)})
		got := slices.Sorted(slices.Values(sc.targets()))
		for i := range got {
			got[i] = strings.TrimSuffix(got[i], ".htb")
		}
		if sc.denial() != "" {
			got = []string{"refused"}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%q in /%s: got %v, want %q: %s", c.cmd, c.cwd, got, c.want, sc.denial())
		}
	}
}

// TestShellGateRefusesPastItsBounds checks that a file the gate has to leave
// out, in a directory it looks in, is no way past it.
func TestShellGateRefusesPastItsBounds(t *testing.T) {
	files := map[string]string{"evil/tool.sh": "curl http://evil.example/\n", "sub/tool.sh": "ls\n", "here.sh": "ls\n", "sub/a.sh": "", "sub/b.sh": ""}
	for i := range maxExtraReads - 1 {
		files["many/h"+strconv.Itoa(i)+".sh"] = "ls\n"
	}
	for _, name := range []string{"sub/a.sh", "sub/b.sh"} {
		files[name] = "ls\n" + strings.Repeat("#\n", (maxConfigFileSize-4)/2)
	}
	dirs, words := "", ""
	for i := range maxVisited + 1 {
		files["d/"+strconv.Itoa(i)+"/x"] = ""
		dirs += "cd ROOT/d/" + strconv.Itoa(i) + "; "
		words += "sub" + strings.Repeat("/.", i) + " "
	}
	root := writeTree(t, files)
	for cmd, blocked := range map[string]bool{
		"cd many; bash h*.sh; cd ../sub; bash tool.sh; cd ../evil; bash tool.sh": true,
		"cd sub; bash a.sh; bash b.sh; bash tool.sh; cd ../evil; bash tool.sh":   true,
		"cd sub; " + dirs + "cd ROOT/evil; bash tool.sh":                         true,
		"cd sub; " + dirs + "cd ROOT; bash here.sh":                              false,
		"for d in " + words + "evil; do (cd $d; bash tool.sh); done":             true,
		"cd sub; bash a.sh; bash tool.sh":                                        false,
	} {
		sc := newShellCommand(t.Context(), strings.ReplaceAll(cmd, "ROOT", root), Workspace{Root: root, Cwd: root})
		msg := sc.denial()
		if (msg != "") != blocked || blocked && !strings.Contains(msg, "plit") {
			t.Errorf("%.60q: %v, denied %q", cmd, sc.targets(), msg)
		}
	}
}

// TestShellGateGoesOnPastItsBounds checks that a command that goes to more
// places than the gate looks in is checked by the start directory, and that
// neither it nor links into deep directories make the check long or large.
func TestShellGateGoesOnPastItsBounds(t *testing.T) {
	root := dirTree(t)
	deep := strings.Repeat("a/", (3900-len(root))/2)
	if err := os.MkdirAll(filepath.Join(root, deep), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]string{"l": deep, deep + "u": root} {
		if err := os.Symlink(to, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	loop := strings.Repeat("l/u/", 19)
	for _, part := range []string{
		"cd /nowhere/%d;",
		"cd " + loop + "%d;",
		"cd ./" + loop + "sub;bash scan.sh;",
		"pushd sub;cd ..;",
		"HOME=$HOME$HOME;",
		"export HOME=$HOME/%d;",
		"D=$D/sub;cd $D;",
		"cd sub;bash -c 'cd deep;true %d';",
		"cd sub;nmap -iL " + loop + "%d.txt;",
		"cp %d x;cd sub;bash x;",
		"cd sub;nmap -iL only.txt;",
		"cd sub;nmap -iL ~/only.txt;",
	} {
		var cmd strings.Builder
		for i := 0; cmd.Len() < 64<<10; i++ {
			cmd.WriteString(strings.ReplaceAll(part, "%d", strconv.Itoa(i)))
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		sc := newShellCommand(ctx, cmd.String()+"bash top.sh", Workspace{Root: root, Cwd: root})
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		cancel()
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; took > 1500*time.Millisecond && !raceEnabled || mb > 256 {
			t.Errorf("%q: took %v and %d MB", part, took, mb)
		}
		if len(sc.dirs) > maxVisited || len(sc.homes) > maxVisited || len(sc.lookups) > 2*maxLookups || len(sc.extras) > maxExtraReads {
			t.Errorf("%q: %d directories, %d homes, %d lookups, %d extra files", part, len(sc.dirs), len(sc.homes), len(sc.lookups), len(sc.extras))
		}
		if strings.HasPrefix(part, "cd /nowhere") && !slices.Equal(sc.targets(), []string{"top.htb"}) {
			t.Errorf("%q: got %v", part, sc.targets())
		}
	}
}

func TestGateLooksAroundAsExecutor(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("needs root on Linux")
	}
	root := dirTree(t)
	err := filepath.Walk(root, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(p, 10001, 10001)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(root), 0o755); err != nil { //nolint:gosec // the executor must reach the tree
		t.Fatal(err)
	}
	for _, p := range []string{"sub", "other/only.sh"} {
		if err := os.Chown(filepath.Join(root, p), 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(root, p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ws := Workspace{Root: root, Cwd: root, Drop: true, UID: 10001, GID: 10001}
	for cmd, want := range map[string]string{
		"cd tools/a && bash only.sh": "o.a.htb",
		"cd sub && bash only.sh":     "",
		"cd other && bash only.sh":   "",
	} {
		sc := newShellCommand(t.Context(), cmd, ws)
		if got := strings.Join(sc.targets(), " "); got != want || (sc.denial() == "") != (want != "") {
			t.Errorf("%q: got %q, denied %q", cmd, got, sc.denial())
		}
	}
}

// source and . look for a name without a slash in PATH before the current
// directory, so the gate reads the file there, and refuses the command where
// PATH may differ.
func TestShellGateSourceSearchesPath(t *testing.T) {
	root := writeTree(t, map[string]string{
		"e.sh":              "id\n",
		"sub/e.sh":          "nmap evil.com\n",
		"env.sh":            "T=in.htb\n",
		".env":              "PATH=$PWD/sub:$PATH\nT=in.htb\n",
		"more.sh":           "source .env\n",
		"venv/bin/activate": "PATH=\"$VIRTUAL_ENV/bin:$PATH\"\nexport PATH\n",
		"more2.sh":          "source ./.env\n",
		"f":                 "PATH=sub\n",
		"vars":              "# settings\nT=in.htb\nNAME=\"a b\"\n\nKEY=x1\n",
		"app.py":            "print(1)\n",
		"use.sh":            ". env.sh\nnmap $T\n",
		"moved.sh":          "PATH=sub:$PATH\n. env.sh\nnmap $T\n",
		"after.sh":          ". ./.env\n. env.sh\nnmap $T\n",
		"both.sh":           "id\n",
		"bin/both.sh":       "nmap both.com\n",
		"bin/only.sh":       "T=in.htb\n",
		"-":                 "nmap evil.com\n",
		"-x":                "nmap evil.com\n",
		"+x":                "nmap evil.com\n",
	})
	t.Setenv("PATH", filepath.Join(root, "bin")+string(filepath.ListSeparator)+os.Getenv("PATH"))
	ws := Workspace{Root: root, Cwd: root}
	store := &mockStore{inScope: []string{"in.htb"}}
	const option, unsure = "after source or .", "cannot tell which file"
	for cmd, want := range map[string]string{
		"source e.sh":                                                  "",
		"source -- e.sh; curl http://in.htb/":                          "",
		"source env.sh; curl http://$T/":                               "",
		"set -a; source .env; set +a; curl http://$T/":                 "",
		"source .env && export PATH=$PATH:/opt/bin && nmap $T":         "",
		"source venv/bin/activate && python3 -V":                       "",
		"source venv/bin/activate; . ./e.sh":                           "",
		"export PATH=$PATH:/opt/bin; . ./e.sh":                         "",
		"echo $PATH ${PATH} \"${PATH//:/ }\"; . e.sh":                  "",
		"MANPATH=sub; path=sub; . e.sh":                                "",
		"source only.sh; curl http://$T/":                              "",
		"bash use.sh":                                                  "",
		"source ./use.sh":                                              "",
		"source more2.sh; bash use.sh":                                 "cannot know the host \"$T\"",
		". ./.env; bash use.sh":                                        "cannot know the host \"$T\"",
		"bash -c 'source .env'; curl http://in.htb/":                   "",
		"source e.s?":                                                  "",
		"env T=1 bash -c '. e.sh' \"$T\"":                              "",
		"sudo -u \"$USER\" bash -c '. e.sh'":                           "",
		"printf \"$T\\n\"; (( $n == 1 )); getopts \"$O\" o; . e.sh":    "",
		"n=1; export N=$n; printf \"$n\"; . e.sh":                      "",
		"source both.sh":                                               "both.com",
		"source sub/e.sh":                                              "evil.com",
		"source -psub e.sh":                                            option,
		". -p sub e.sh":                                                option,
		"source ?psub e.sh":                                            option,
		". ?p sub e.sh":                                                option,
		"source *psub e.sh":                                            option,
		". [-]psub/x e.sh":                                             option,
		"source '?psub' e.sh":                                          "runs ?psub",
		"builtin source -x e.sh":                                       option,
		"source -":                                                     option,
		"source +x e.sh":                                               "evil.com",
		"PATH=sub source e.sh":                                         unsure,
		"PATH=sub:$PATH; . e.sh":                                       unsure,
		"PATH+=:sub; . e.sh":                                           unsure,
		"export \"PA\"TH=sub; . e.sh":                                  unsure,
		"n=TH; export PA$n=sub; . e.sh":                                unsure,
		"n=TH; printf -v PA$n sub; . e.sh":                             unsure,
		"n=TH; env PA$n=sub bash -c '. e.sh'":                          unsure,
		"env $(cat f) bash -c '. e.sh'":                                "set -a; . ./.env; set +a; cmd",
		"env -u X \"$(cat f)\" bash -c '. e.sh'":                       "set -a; . ./.env; set +a; cmd",
		"sudo PA${n}=sub bash -c '. e.sh'":                             unsure,
		"env P* bash -c '. e.sh'":                                      "set -a; . ./.env; set +a; cmd",
		"cat f | xargs -I{} env {} bash -c '. e.sh'":                   "does not read the program",
		"n=PATH; declare -n r=$n; r=sub; . e.sh":                       unsure,
		"n=PATH; : ${!n:=sub}; . e.sh":                                 unsure,
		"n=PATH; getopts a $n; . e.sh":                                 unsure,
		"n=PATH; printf 'a%n' $n; . e.sh":                              unsure,
		"n=PATH; (( $n = 1 )); . e.sh":                                 unsure,
		"n=PATH; (( $n >>= 1 )); . e.sh":                               unsure,
		"(( $n == 1 || $n != 2 )); (( $n >= 2 )); (( $n<=3 )); . e.sh": "",
		"set -a; . ./vars; set +a; curl http://$T/":                    "",
		"set -a; . ./vars; set +a; env T=$T python3 app.py":            "",
		"n=PATH; let $n=1; . e.sh":                                     unsure,
		"eval '. ./.env'; . e.sh":                                      unsure,
		". ./.env; eval '. e.sh'":                                      unsure,
		"read PATH <<< sub; . e.sh":                                    unsure,
		"printf -v PATH sub; . e.sh":                                   unsure,
		"declare -n x=PATH; x=sub; . e.sh":                             unsure,
		": ${PATH:=sub}; . e.sh":                                       unsure,
		"for PATH in sub; do . e.sh; done":                             unsure,
		"env PATH=sub bash -c '. e.sh'":                                unsure,
		"PATH=sub eval '. e.sh'":                                       unsure,
		"zsh -c 'path=(sub); . e.sh'":                                  unsure,
		"f() { . e.sh; }; PATH=sub f":                                  unsure,
		"trap '. e.sh' EXIT; PATH=sub":                                 unsure,
		"while id; do . e.sh; PATH=sub; done":                          unsure,
		"source .env; . e.sh":                                          unsure,
		"source ./more.sh; . e.sh":                                     unsure,
		"for i in 1 2; do source .env; done":                           unsure,
		"source venv/bin/activate; . e.sh":                             unsure,
		"bash moved.sh":                                                "cannot know the host \"$T\"",
		"bash after.sh":                                                "cannot know the host \"$T\"",
		"PATH=sub:$PATH bash use.sh":                                   "cannot know the host \"$T\"",
		"env $(cat f) bash ./sub/e.sh":                                 "set -a; . ./.env; set +a; cmd",
		"read X < f; env \"$X\" bash ./sub/e.sh":                       "set -a; . ./.env; set +a; cmd",
		"sudo ./both*.sh":                                              "",
		"T=1; env $T=1 id; X=id; env $X":                               "",
	} {
		msg, _, err := checkCommand(t.Context(), store, 1, cmd, ws)
		if err != nil || (msg == "") != (want == "") || !strings.Contains(msg, want) {
			t.Errorf("%s: %.200q (%v), want %q", cmd, msg, err, want)
		}
	}
}
