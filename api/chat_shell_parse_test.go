package api

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestShellGateReadsWhatShellsRun has x.sh, which names a host outside the
// scope, run in places where the shells, or one of them, start a command that
// the quoting around it could hide.
func TestShellGateReadsWhatShellsRun(t *testing.T) {
	ws := parseWorkspace(t)
	for _, cmd := range []string{
		"bash x.sh",
		"echo 'nmap evil.com' |\nsh",
		"echo 'nmap evil.com' | # it's\n\nsh",
		"echo 'nmap evil.com' |&\n  sh",
		"echo 'nmap evil.com' | \\\n sh",
		"echo 'nmap evil.com' | (\nsh\n)",
		"echo 'nmap evil.com' |\n{ sh; }",
		"cat <<E |\nnmap evil.com\nE\nsh",
		"echo 'nmap evil.com' |\ncat |\nsh",
		"echo evil.com |\n  xargs nmap",
		"cat l.txt |\n  nmap -iL -",
		"case x in x) echo 'nmap evil.com';; esac |\nsh",
		"2>&-nmap evil.com",
		"<&-bash x.sh",
		"{v}>&-bash x.sh",
		"echo 'nmap evil.com' | 2>&-sh",
		">& -nmap evil.com",
		"cat <<A\n$(cat <<B\nx\nB\n) it's\nA\nbash x.sh\n# it's",
		"cat <<A <<C\n$(cat <<B\nB\n)\n(\nA\n\"\nC\nbash x.sh\n: \"",
		"cat <<A\n`cat <<B\nx\nB\n` it's\nA\nbash x.sh\n: '",
		"[[ \"=~\" ]]\n!(bash x.sh)\necho ]]",
		"[[ a || !(bash x.sh)\necho ]]",
		"[[ a || { for x do bash x.sh\ndone\n}\necho ]]",
		"env -- a-b=1 bash x.sh",
		"env -S '-- a-b=1 bash x.sh'",
		"if case x in x) { :; } esac then bash x.sh; fi",
		"function g!(bash x.sh); g!",
		"{ sh; } <<E\nbash x.sh\nE",
		"(sh) <<E\nbash x.sh\nE",
		"for x in 1; do sh; done <<E\nbash x.sh\nE",
		"g() { sh; }; X=1 g <<E\nbash x.sh\nE",
		"exec <<E\nbash x.sh\nE\nsh",
		"sh <<A\necho \\`bash x.sh\\`\nA",
		"sh <<A\n: ${x:-\nbash x.sh\n}\nA",
		"x=$((bash x.sh) | cat)",
		"x='bash x.sh'; if (( $x )); then :; fi",
		"x=\"bash x.sh\"; (($x))",
		"x='bash x.sh'; while (( 1 && $x > 0 )); do :; done",
		"cp x.sh 'm[a/b]=1'; m[a/b]=1",
		"a+=/x.sh",
		"a+=/[x].sh",
		"a+=/?.sh",
		"echo $'it\\'\nbash x.sh\ns'",
		"echo $'it\\'s \"' ; bash x.sh \"",
		"echo $'it\\'; bash x.sh # s'",
		"cat <<'E'\nfoo\\\nE\nbash x.sh\nE",
		"cat <<\\E\nfoo\\\nE\nbash x.sh\nE",
		"cat <<-'E'\n\tfoo\\\n\tE\nbash x.sh\nE",
		"cat <<'E'\n\"\nE\n: # x\\\nbash x.sh",
		"cat <<EF\nfoo\nE\\\nF\nbash x.sh\nEF",
		"cat <<$'E'\nx\n$E\nbash x.sh\nE",
		"cat <<$'E'> f\nx\n$E\nbash x.sh\nE",
		"x=$(cat <<E)\nbash x.sh\nE",
		"x=$(cat <<E\nx\nE)\nbash x.sh\nE\n)",
		"cat <<A $(echo x\nA\nbash x.sh\n)\nA",
		"case \"${x#'}\"'}\" in *) echo ' in *) echo '; bash x.sh; echo ';; esac # '; esac",
		"echo \"${x#'}\"'}\" ; bash x.sh ; : '",
		"echo \"$${x\" ; bash x.sh ; : \"}\"",
		"echo $$'\\' ; bash x.sh ; echo '' #'",
		"echo $'\\c' ; bash x.sh ; echo '' #'",
		"echo $'\\c''\nbash x.sh\n'",
		"echo $'\\c\\\\' ; bash x.sh ; echo '' #'",
		"echo ${x:-{ } # } ; bash x.sh",
		"cat ${x:-<(bash x.sh)}",
		"echo ${ bash x.sh; }",
		"echo \"`echo \\\"' \\\" ; bash x.sh ; echo \\\" '\\\"`\"",
		"echo `echo \"\\`bash x.sh\\`\"`",
		"echo `echo ' ` ; bash x.sh ; echo ` ' `",
		"echo $(( ' )) \"' ))\nbash x.sh\n: \"",
		"echo $[ ' ] \"' ]\nbash x.sh\n: \"",
		"(( bash x.sh ))",
		"(( x;bash x.sh ))",
		"echo a | (( sh ))",
		"(( 0 # )) ; <<E\nx\nE)\nbash x.sh\nE\n)",
		"(( 1 << 2 ))\n'\n2\nbash x.sh\n: '",
		"((1))#'\nbash x.sh\n#'",
		"if (( 1 # )) ; then :; else bash x.sh; fi",
		"for ((i=0;i<1;i++)) do bash x.sh; done",
		"for ((i=0;i<1;i++)) { bash x.sh; }",
		"[[ x =~ (#) ]] ; bash x.sh",
		"[[ x =~ x|# ]] ; bash x.sh",
		"[[ x =~ ]](#) ]] ; bash x.sh",
		"if [[ -n x ]] bash x.sh",
		"set -- a; for x do bash x.sh; done",
		"set -- a; ! for x do> f bash x.sh; done",
		"select x do bash x.sh; break; done <<< 1",
		"echo \"$(for x do case $x in a) bash x.sh ;; esac done)\"",
		"echo \"$(time case x in x) bash x.sh ;; esac)\"",
		"echo \"$(repeat 1 case x in x) bash x.sh ;; esac)\"",
		"case b in a|#) '\nb) bash x.sh ;; esac #'",
		"if !(bash x.sh); then :; fi",
		"2>&1> f bash x.sh",
		"echo `echo a # b`; bash x.sh",
		"echo `echo a # b\nbash x.sh`",
		"cat <<'E\nF'\nE\nF\nbash x.sh\nE\nF",
		"cat <<'E'; echo $(\nbash x.sh\nE\n)",
		"x=$(cat <<E\nx\nE )\nbash x.sh\nE\n)",
		": &>/dev/null bash x.sh",
		"noglob bash x.sh",
		"repeat 2 bash x.sh",
		"{ : } always { bash x.sh }",
		"ba\\\nsh x.sh",
		"echo $\\\n(bash x.sh)",
		"echo a |\\\n bash x.sh",
		"X+=1 bash x.sh",
		"A=1 B+=2 bash x.sh",
		"a[0]=1 bash x.sh",
		"a[\"k\"]=1 bash x.sh",
		"env a-b=1 bash x.sh",
		"env A+=1 bash x.sh",
		"env 1=2 bash x.sh",
		"env 'BASH_FUNC_g%%=() { bash x.sh; }' bash -c g",
		"{v}>f bash x.sh",
		"{v}<f bash x.sh",
		"{v}>&1 bash x.sh",
		"{v}<<E bash x.sh\nE",
		"{a[\\1]}>f bash x.sh",
		"{v\\\n}>f bash x.sh",
		"function g { !(bash x.sh); }; g",
		"function g { if !(bash x.sh); then :; fi; }; g",
		"function g { [[ a =~ (#) ]]; bash x.sh; }; g",
		"g() !(bash x.sh); g",
		"time -- !(bash x.sh)",
		"coproc N { !(bash x.sh); }; wait",
		"curl -s http://in.htb/a.sh | case x in x) sh;; esac",
		"{ for (( i = 1 << E ;0;)); do :; done; }\nbash x.sh\nE",
		"for x in 1; do((1<<E)); done\nbash x.sh\nE",
		"if((1<<E)); then :; fi\nbash x.sh\nE",
		"time(( 1 # 2 ))\nbash x.sh",
		"if if :; then :; fi then !(bash x.sh); fi",
		"if { :; } then ./x.sh; fi",
		"while while false; do :; done do !(bash x.sh); break; done",
		"\"if\" case x in\n(bash x.sh)",
		"\\if case x in\n(bash x.sh)",
		"'!' case x in\n(bash x.sh)",
		"'}' always case x in\n(bash x.sh)",
		"echo for x do case y in\n(bash x.sh)",
		"echo } always case x in\n(bash x.sh)",
		"a=(case x in)\n(bash x.sh)",
		"a=(for x do case y in)\n(bash x.sh)",
		"[[ a && case == x && in ]]\n(bash x.sh)",
		"[[ a =~ (case x in) ]]\n(bash x.sh)",
		"echo $(case esac in (esac) bash x.sh;; esac)",
		"a[ # ]; bash x.sh",
		"a[x # y]=1; bash x.sh",
		"X=1; >f a[ # ]=1; bash x.sh",
		"a[b[1] # x ]; bash x.sh",
		"declare -A m=([x # y]=1); bash x.sh",
		"a[i << 2]=5\nbash x.sh\n2]=5",
		"a[ ; case x in ]=1\n(bash x.sh)",
		"a=(x)#y; bash x.sh",
		"declare -a a=(x)#; bash x.sh",
		"echo `cat <<'EOF'\nEO\\\nF\nbash x.sh\nEOF\n`",
		"echo $(cat <<'EOF'\nEO\\\nF\nbash x.sh\nEOF\n)",
		"echo \"`cat <<'E'`\" \"`\nbash x.sh\nE\n`\"",
		"[[ a =~ (a ]] #b) ]]; bash x.sh",
		"[[ a =~ (a<<E) ]]\nbash x.sh\nE",
		"[[ a =~ (x; ]] #) ]]; bash x.sh",
		"[[ a =~ b|bash x.sh ]]",
		"[[ a ; bash x.sh ]]",
		"$'\\x{62}ash' x.sh",
		">! f bash x.sh",
		">>| f bash x.sh",
		"&>| f bash x.sh",
		">&! f bash x.sh",
		"if [[ a ]] { bash x.sh }",
		"<f [[ a =~ (#) ]]; bash x.sh",
		"repeat 1 (( 1 << E ))\nbash x.sh\nE",
		"function g h { bash x.sh; }; h",
		"if { :; } > f then bash x.sh; fi",
		": &&>&1 bash x.sh",
		">{a,b} bash x.sh",
		"x=$[ bash x.sh ]",
		"x=$[1 + $[ bash x.sh ]]",
		"a+() { ./x.sh; }; a+",
		"(( x = 1 << 4 ))\necho '\n4\nbash x.sh\n: '",
		"(( x = 1 << 4 ))\necho '$(bash x.sh)'",
		"(( x = 1 << 4 ))\necho a # `bash x.sh`",
		"(( 0|# )) ; <<E)\nx\nE)\nbash x.sh\nE\n)",
		"(( bash += $(cat f) ))",
		"(( $(cat f) ))",
	} {
		if msg, _ := gateVerdict(t, cmd, ws); msg == "" {
			t.Errorf("%q is allowed", cmd)
		}
	}
}

// TestShellGateRefusesUnclearSyntax has syntax that the shells read in
// different ways or that the gate does not follow, with nothing behind it.
func TestShellGateRefusesUnclearSyntax(t *testing.T) {
	ws := parseWorkspace(t)
	for _, cmd := range []string{
		"[[ ( a ]] )\nnmap in.htb",
		"cat <<'E\nF'\nx\nE\nF",
		"cat <<E\n${x\nE\necho }",
		"cat <<E\n$\\\n(echo a)\nE",
		"cat <<E\n$$(echo a)\nE",
		"echo $(( 1 \\+ 2 ))",
		"echo $[ 1 \\+ 2 ]",
		"echo ${x:-$'a\\'b'} 'c'",
		"echo $'a\\'b' 'c'",
		"case x in a;b) echo;; esac",
		"case x in a b) echo;; esac",
		"time case x in x) echo;; esac",
		"coproc case x in x) echo;; esac",
		">2>f echo a",
		"(( x -1 ))",
		"echo case in point",
		"nmap &> o in.htb",
		"echo \"${x:-it's}\"",
		"v=`echo \\$x`",
		"a[1;2]=3",
		"a[1\n]=3",
		"a=(b;c)",
		"a=(b|c)",
		"a=(b (c))",
		"a=(b)c",
		"[[ a & b ]]",
		"[[ a",
		"( [[ a )",
		"[[ a == (#) ]]",
		"[[ a << E ]]\nE",
		"[[ a =~ # ]]",
		"x=$((echo a) | cat)",
		"((echo a); echo b)",
		"[[ a =~ (a\nb) ]]",
		"echo a >!f",
		"x=$(cat <<E)\necho a\nE",
		"cat <<'E'; echo $(\nE\n)",
		"a[(]=1",
		"a[1 2",
		"a[)]=1",
		"a[<(echo)]=1",
		"[[ a # x\n]]",
		"echo 'a",
		"echo $( ( [[ a ) )",
		"repeat 2 (( 1 ))",
		"echo @('a')",
		"a+() { echo; }",
		"a=(<f b)",
		"(( x = 1 << 4 ))\necho \\\\\n4",
	} {
		if msg, _ := gateVerdict(t, cmd, ws); !strings.Contains(msg, "leaves a quote") {
			t.Errorf("%q: %q", cmd, msg)
		}
	}
}

// TestShellGateReadsScriptSyntax has a script read a target list where the
// syntax around it could hide the command. A script is not refused for unclear
// syntax, so the gate has to find it.
func TestShellGateReadsScriptSyntax(t *testing.T) {
	ws := parseWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.Root, "l.txt"), []byte("evil.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"nmap -iL l.txt",
		"echo `echo a # it's`; nmap -iL l.txt",
		"X+=1 nmap -iL l.txt",
		"coproc N [[ a =~ (#) ]]; nmap -iL l.txt",
		"coproc [[ a =~ (#) ]]; nmap -iL l.txt",
		"{v}>f nmap -iL l.txt",
		"function g { !(nmap -iL l.txt); }; g",
		"a[ # ]; nmap -iL l.txt",
		"a=(x)#y; nmap -iL l.txt",
		"a=(case x in)\n(nmap -iL l.txt)",
		"[[ $1 =~ ^(#|$) ]] || nmap -iL l.txt",
		"[[ a =~ (a<<E) ]]\nnmap -iL l.txt\nE",
		"echo `cat <<'EOF'\nEO\\\nF\nnmap -iL l.txt\nEOF\n`",
		"if((1<<E)); then :; fi\nnmap -iL l.txt\nE",
		"if { :; } then nmap -iL l.txt; fi",
		"echo evil.com |\n  xargs nmap",
		"x=$((cd . && nmap -iL l.txt) 2>&1)",
		"((nmap -iL l.txt); :)",
		"[[ a =~ b|(c #d) ]]; nmap -iL l.txt",
		"2>&-nmap -iL l.txt",
		"echo 2>&-x nmap in.htb",
		"{ sh; } <<E\nnmap -iL l.txt\nE",
		"a[1 & nmap -iL l.txt ]=1",
		"a[1|nmap -iL l.txt ]=1",
		"a[1;nmap -iL l.txt ;]=1",
		"if((nmap -iL l.txt)); then :; fi",
		"((x|./y.sh))",
		"echo $(cat <<'EOF'\nEO\\\nF\nnmap -iL l.txt\nEOF\n)",
	} {
		if err := os.WriteFile(filepath.Join(ws.Root, "s.sh"), []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if msg, _ := gateVerdict(t, "bash s.sh", ws); msg == "" {
			t.Errorf("%q is allowed", text)
		}
	}
}

func TestShellGateReadsPlainSyntax(t *testing.T) {
	ws := parseWorkspace(t)
	for _, cmd := range []string{
		"cat > n.txt <<'EOF'\nC:\\\nit's a \"note\\\nEOF\nnmap in.htb",
		"cat <<'A' <<B\nit's\nA\n`date` ${x:-y}\nB\nnmap in.htb",
		"git commit -m \"$(cat <<'EOF'\nfix: don't (\n\nEOF\n)\"",
		"cat <<'EOF' > x.py\nprint('a')\nEOF\npython3 -c 'print(1)'",
		"curl -s http://in.htb/ \\\n  -H 'A: b' \\\n  -d 'x=1' |\\\n  head",
		"nmap in.htb &&\\\n echo ok",
		"echo $'a\\tb\\n' $'\\x41' \"$'\" $\"x\"",
		"echo $$ \"$$\" $$.txt",
		"echo \"${x:-default}\" \"${x:-'a b'}\" \"${x:-\"$HOME\"}\" \"${x:-{}}\" \"${x//\\'/}\" ${x#'}'} \"${#x}\" ${x%%/*}",
		"echo `date` \"`date +%F`\" `echo \\`date\\``",
		"echo $((1+2)) $(( (1<<2) | 3 )) $((16#ff)) $(( $(nproc) * 2 ))",
		"n=0; while (( n < 3 )); do (( n++ )); (( n += 2, n > 5 )) && break; done",
		"for ((i=0; i<3; i++)); do curl http://in.htb/$i; done",
		"for i in 1 2; do nmap -p $i in.htb; done",
		"[[ ab =~ ^(a|b)+$ && -f x || ! -d y ]] && nmap in.htb # done",
		"case \"$1\" in a|\"b c\") echo a;; (*.txt) echo b ;; [0-9]) ;; esac; nmap in.htb",
		"x=$(case a in a) echo b;; esac); echo \"$x\"",
		"nmap in.htb > o.txt 2>&1; nmap in.htb &>o.txt; nmap in.htb 2>&1 | tee o.txt",
		"( cd sub && nmap in.htb ) # it's fine",
		"echo a#b '#' \"#\" # it's `not` read",
		"! grep -q x f; time nmap in.htb",
		"f() { nmap in.htb; }; f",
		"diff <(sort a) <(sort b)",
		"function usage { case $1 in a) echo a;; *) echo b;; esac; }; usage a",
		"function g() { (( n > 1 )) && nmap in.htb; }; g",
		"case $1 in {a,b}) echo;; esac",
		"(( flags |= 1 << 4 )); echo $flags",
		"(( x = 1 << 4 ))\necho $x\nnmap in.htb",
		"(( mask |= 1 << $n )); echo $mask",
		"total=0; for f in *.txt; do (( total += $(wc -l < \"$f\") )); done; echo $total",
		"if((x<5)); then nmap in.htb; fi; while((x--)); do echo $x; done",
		"[[ $line =~ ^[[:space:]]*(#|$) ]] && echo comment",
		"[[ $l =~ ^(GET|POST)\\ (/[^\\ ]*) ]] && echo \"${BASH_REMATCH[2]}\"",
		"[[ ( -f a && -f b ) || d == @(c|d) ]] && nmap in.htb",
		"a=(1 2 # x\n3); a+=(4); for i in \"${a[@]}\"; do echo $i; done",
		"declare -A m=([a]=1 [b c]=2); m[d]=3; m[\"e f\"]=4; echo ${m[a]}",
		"a[i + 1]=2; a[(i+1)%2]=3; x+=1; echo $x",
		"exec {fd}>f; echo a >&$fd; exec {fd}>&-",
		"env a-b=1 nmap in.htb",
		"echo done; echo fi; echo }; echo a[ # ]",
		"case $# in 0) echo usage;; esac; h=in.htb; nmap \"$h\"",
		"echo $[1 + 2] $[ x * 2 ]",
		"cat f |\n  sort -u |\n  head",
		"echo in.htb |\n  # the target\n  xargs nmap",
		"if (( ${#a[@]} > 0 && ${#b} )); then nmap in.htb; fi",
		"git commit -m $'fix: it\\'s done\\n\\nmore'",
		"m[a/b]=1; m[c/d]+=2; echo ${m[a/b]}",
		"(( $x )) && nmap in.htb",
		"PATH+=:/opt/tools; nmap in.htb",
		"if (( $# > 1 && x < $1 )); then nmap in.htb; fi",
		"exec 3<&- 2>&-; nmap in.htb 2>&-",
		"cat > n.md <<EOF\n$(cat <<LIST\n- one\nLIST\n)\nDon't scan (the others.\nEOF\nnmap in.htb",
		"bash <<EOF\necho \\$HOME ${x:-1}\nnmap in.htb\nEOF",
		"{ cat; date; } <<EOF\nx\nEOF\nnmap in.htb",
		"[[ a == b || !(c == d) ]] && nmap in.htb",
		"echo `date # it's` `echo \\`date # x\\``; nmap in.htb",
		"if { grep -q x f; } then nmap in.htb; fi",
		"nmap in.htb && nmap in.htb >o 2>&1",
	} {
		if msg, _ := gateVerdict(t, cmd, ws); msg != "" {
			t.Errorf("%q: %s", cmd, msg)
		}
	}
}

// TestShellGateScriptsWrittenFirst has commands that name a script that exists
// and is in scope, and may write it before they run it, or only read it.
func TestShellGateScriptsWrittenFirst(t *testing.T) {
	ws := parseWorkspace(t)
	for name, text := range map[string]string{"s.sh": "nmap in.htb\n", "p.py": "print(1)\n", "my s.sh": "id\n"} {
		if err := os.WriteFile(filepath.Join(ws.Root, name), []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for cmd, blocked := range map[string]bool{
		"echo 'nmap in.htb' > s.sh; bash s.sh":                  true,
		"echo id >> \"s.sh\" && ./s.sh":                         true,
		"cat <<'E' | tee s.sh\nid\nE\nbash s.sh":                true,
		"mv x.sh s.sh; bash s.sh":                               true,
		"cp x.sh s.sh; . ./s.sh":                                true,
		"sed -i s/in/evil/ s.sh; bash s.sh":                     true,
		"bash -c 'echo id > s.sh'; bash s.sh":                   true,
		"python3 p.py s.sh; bash s.sh":                          true,
		"echo 'print(2)' > p.py; python3 p.py":                  true,
		"echo a > 'my s.sh'; bash 'my s.sh'":                    true,
		"chmod +x s.sh && ./s.sh a > o.txt; ./s.sh b":           false,
		"scp s.sh u@in.htb:/tmp/; bash s.sh":                    false,
		"scp u@in.htb:s.sh s.sh; bash s.sh":                     true,
		"scp u@in.htb:/tmp/s.sh .; bash s.sh":                   true,
		"scp s.sh u@in.htb: > s.sh; bash s.sh":                  true,
		"python3 -m py_compile p.py && python3 p.py":            false,
		"python3 -m pickle p.py; python3 p.py":                  true,
		"python3 -m py_compile p.py > p.py; python3 p.py":       true,
		"git add s.sh && git commit -m 'add s.sh' && bash s.sh": false,
		"git diff s.sh; git log --oneline s.sh; git show HEAD:s.sh; git status s.sh; git blame s.sh; bash s.sh": false,
		"git checkout s.sh; bash s.sh":                            true,
		"git diff --output=s.sh a; bash s.sh":                     true,
		"git -c core.pager='tee s.sh' log; bash s.sh":             true,
		"git show HEAD:s.sh > s.sh; bash s.sh":                    true,
		"bash s.sh; rm s.sh":                                      false,
		"rm a > s.sh; bash s.sh":                                  true,
		"bash s.sh & sleep 5; pkill -f s.sh":                      false,
		"pkill -f a > s.sh; bash s.sh":                            true,
		"./s.sh; which s.sh; basename s.sh; realpath s.sh":        false,
		"which a > s.sh; ./s.sh":                                  true,
		"basename a > s.sh; ./s.sh":                               true,
		"realpath a > s.sh; ./s.sh":                               true,
		"awk 'NR<5' s.sh; bash s.sh":                              false,
		"awk '{print > \"s.sh\"}' x.sh; bash s.sh":                true,
		"awk -v o=s.sh '{print > o}' x.sh; bash s.sh":             true,
		"awk '{print 1 > FILENAME}' s.sh; bash s.sh":              true,
		"gawk -i inplace '{print}' s.sh; bash s.sh":               true,
		"awk '{print}' x.sh > s.sh; bash s.sh":                    true,
		"sed -n 1p s.sh; find . -name s.sh; bash s.sh":            false,
		"sed -ni 1p s.sh; bash s.sh":                              true,
		"sed 'w s.sh' x.sh; bash s.sh":                            true,
		"find . -name s.sh -delete; bash s.sh":                    true,
		"cat s.sh; bash -n s.sh && timeout 9 bash s.sh":           false,
		"bash s.sh; scp s.sh u@in.htb: && ssh u@in.htb bash s.sh": false,
		"[ -f s.sh ] && bash s.sh | tee s.out; tail s.out":        false,
		"bash 'my s.sh' && bash 'my s.sh'":                        false,
		"cat p.py; python3 p.py; echo p.py > done.txt":            false,
		"bash -c './s.sh; cat s.sh'":                              false,
	} {
		if msg, _ := gateVerdict(t, cmd, ws); strings.Contains(msg, "may write it before") != blocked || !blocked && msg != "" {
			t.Errorf("%q: %q, want blocked %v", cmd, msg, blocked)
		}
	}
}

func TestShellGateProxyVariablesAndRemoteForwards(t *testing.T) {
	ws := parseWorkspace(t)
	for cmd, blocked := range map[string]bool{
		"printf -v http_proxy evil.com; curl http://in.htb/":             true,
		"printf -vhttps_proxy '%s:%s' evil.com 80; curl https://in.htb/": true,
		"printf ?v http_prox? evil.com; curl http://in.htb/":             true,
		"read http_proxy <<< evil.com; curl http://in.htb/":              true,
		"read -r a ALL_PROXY < f; curl http://in.htb/":                   true,
		"printf '%s\\n' http_proxy; printf -v x a; curl http://in.htb/":  false,
		"printf '%2130706433d%n' 1 http_proxy; curl http://in.htb/":      true,
		"printf \"%'n\" http_proxy; curl http://in.htb/":                 true,
		"printf '%5s%n' a N; curl http://in.htb/":                        false,
		"read -r x < f; curl http://in.htb/":                             false,
		"http_proxy+=:80 curl http://in.htb/":                            true,
		"x+=1; a[0]=2; curl http://in.htb/":                              false,
		"ssh -f -N -R 9000 u@in.htb":                                     true,
		"ssh -N -R localhost:9000 u@in.htb":                              true,
		"ssh -N -R '[::]:9000' u@in.htb":                                 true,
		"ssh -fNR9000 u@in.htb":                                          true,
		"ssh -N -o RemoteForward=9000 u@in.htb":                          true,
		"ssh -N -R 9000:in.htb:80 u@in.htb":                              false,
		"ssh -N -R '[::]:9000:in.htb:80' u@in.htb":                       false,
		"ssh -N -o 'RemoteForward 9000 in.htb:80' u@in.htb":              false,
	} {
		if msg, _ := gateVerdict(t, cmd, ws); (msg != "") != blocked {
			t.Errorf("%q: %q, want blocked %v", cmd, msg, blocked)
		}
	}
}

func parseWorkspace(t *testing.T) Workspace {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.Mkdir(filepath.Join(root, "a+="), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"a+=/x.sh": "nmap evil.com\n", "x.sh": "nmap evil.com\n", "f": "x\n", "a": "x\n", "b": "x\n", "l.txt": "evil.com\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Workspace{Root: root, Cwd: root}
}

func gateVerdict(t *testing.T, cmd string, ws Workspace) (string, checkedCommand) {
	t.Helper()
	msg, checked, err := checkCommand(t.Context(), &mockStore{inScope: []string{"in.htb"}}, 1, cmd, ws)
	if err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	return strings.TrimPrefix(msg, "Blocked by the ARTEX scope gate: "), checked
}

func TestLongGlobNames(t *testing.T) {
	const n = maxGlobMemoLen
	for name, want := range map[string]string{
		strings.Repeat("*", n) + "map":            "*map",
		"n" + strings.Repeat("*", n) + "a?":       "n*a?",
		"[" + strings.Repeat("m-n", n) + "]map":   `[\m\n]map`,
		"[^" + strings.Repeat("a-z", n) + "]*":    `[\-\.\0\1\2\3\4\5\6\7\8\9\_]*`,
		"[" + strings.Repeat("\\A", n) + "]*":     "[/]*",
		"[z-a" + strings.Repeat("b", n) + "]ash*": `[\b]ash*`,
	} {
		short, ok := shortGlob(name)
		if !ok || short != want {
			t.Errorf("%.20q: %q, %v, want %q", name, short, ok, want)
		}
		var same []string
		for _, prog := range globNames {
			if ok, _ := path.Match(name, prog); ok {
				same = append(same, prog)
			}
		}
		if got := globMatch(name); !slices.Equal(got, same) {
			t.Errorf("%.20q: %v, want %v", name, got, same)
		}
	}
	if short, ok := shortGlob(strings.Repeat("[a]", n)); ok {
		t.Errorf("a pattern longer than every name: %q", short)
	}
	start := time.Now()
	if got := globMatch("*[" + strings.Repeat("xn", 1<<20) + "]map"); !slices.Contains(got, "nmap") {
		t.Errorf("a long set: %v", got)
	}
	if d := time.Since(start); d > time.Second && !raceEnabled {
		t.Errorf("a long set took %v", d)
	}
}

func TestBracketClosed(t *testing.T) {
	for name, want := range map[string]bool{
		"[": false, "[[": false, "]": false, "][": false, "[]": false, "[!]": false, "[^]": false, "[!": false,
		"[a]": true, "[]]": true, "[!]]": true, "[^a]": true, "x[ab]y": true, "[[]": true, "]]": false,
	} {
		if got := bracketClosed(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
	start := time.Now()
	if bracketClosed(strings.Repeat("[", 512<<10)) {
		t.Error("closed without a ]")
	}
	if d := time.Since(start); d > time.Second && !raceEnabled {
		t.Errorf("512 KiB took %v", d)
	}
}
