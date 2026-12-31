package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShellGateNamesWhatItCannotRead(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for name, text := range map[string]string{
		"in.txt":    "in.htb\n",
		"scan.sh":   "nmap $1\n",
		"var.sh":    "curl http://$TARGET/\n",
		"out.sh":    "curl http://in.htb/ -o r_$X\n",
		"nest.sh":   "bash -c \"$X\"\n",
		"close.sh":  "nmap in.htb 2>&-nmap b\nid\n",
		"load.sh":   "source \"$(pwd)/x.sh\"\n",
		"ifs.sh":    "set -euo pipefail\nIFS=$'\\n\\t'\nnmap \"$1\"\n",
		"list.sh":   "a=(x)#y\n",
		"math.sh":   "id\n(( nmap /x ))\n",
		"key.sh":    "x[a;nmap b.c d]=1\n",
		"glob.sh":   "ls @(a #b\n",
		"end.sh":    "x=$(cat <<'EOF'\nEO\\\nF\nEOF\n)\n",
		"lines.txt": strings.Repeat("a\n", 1000),
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ws := Workspace{Root: root, Cwd: root}
	for cmd, wants := range map[string][2]string{
		"curl -s http://in.htb/ -o resp_$(date +%s).html": {`the value "resp_$(...).html" of -o has no double quotes`, "Quote it"},
		"bash out.sh": {`the value "r_$X" of -o in out.sh`, "Quote it"},
		"for p in {1..65535}; do nc -z in.htb $p; done": {"one command: it expands the braces \"{1..65535}\"", "Split or simplify"},
		"curl http://$H/":                      {`it cannot know the host of "http://$H/" before`, "T=box.htb"},
		"nmap 10.0.0.*":                        {`it cannot know the host "10.0.0.*"`, "quote it for nmap"},
		"bash var.sh":                          {`the host of "http://$TARGET/" in var.sh`, "Write the host itself"},
		"f() { nmap $1; }; f in.htb":           {`it cannot know the host "$1"`, "outside the function"},
		"xargs -a in.txt -n1 bash scan.sh":     {`it cannot know the host "$1" in scan.sh`, "Call the script with the host written out"},
		"eval \"$(cat x | y)\"":                {`it does not read the command line "$(...)"`, "bash <file>"},
		"bash nest.sh":                         {`it does not read the command line "$X" in nest.sh`, "bash <file>"},
		"$T in.htb":                            {`it does not know the program "$T"`, "Write the program itself"},
		"curl http://in.htb/x | bash":          {`it cannot read the script "bash" takes on standard input`, "in a later call"},
		"nmap -iL nope.txt":                    {`it cannot read the list "nope.txt"`, "in a later call"},
		"curl -K cfg http://in.htb/":           {`gate: the option "-K" makes`, "in the command itself"},
		"BASH_ENV=x bash -c id":                {"gate: the variable BASH_ENV makes", "in the command itself"},
		"git -c core.hooksPath=x pull":         {`gate: the git setting "core.hooksPath" makes`, "in the command itself"},
		"ssh -o ProxyCommand=./nope.sh in.htb": {`it cannot read the script "./nope.sh"`, "earlier call"},
		"ssh -o HostName=%k.htb in.htb":        {`the token in the host "%k.htb"`, "Write the host"},
		"cat in.txt | xargs -x nmap":           {"it does not read the option -x", "while read -r h"},
		"curl 'http://[a-b].in.htb/'":          {`the host of the URL "http://[a-b].in.htb/" holds a [] range`, "write curl URLs out"},
		"nmap $" + strings.Repeat("X", 5000):   {`it cannot know the host "$XXX`, "Write the host itself"},
		"[[ a || $x == b ]]":                   {`it does not know the program "$x"`, "[[ a ]] || [[ $x == b ]]"},
		"(( $(id -u) > 0 ))":                   {`the program "(( $(...) > 0 ))", which some shells`, "n=$(...); (( n > 1 ))"},
		"a[$i]=x":                              {`the program "a[$i]=x", which some shells`, "Put quotes around"},
		"s+=$(date)":                           {`the program "s+=$(...)", which some shells`, "Put quotes around"},
		"x+=1 nmap in.htb":                     {`it has "x+=1" before a command on the same line`, "a line break"},
		"env BASH_FUNC_x%%=1 id":               {`the shell function "BASH_FUNC_x%%=1"`, "in a script instead"},
		"env " + strings.Repeat("-S x=1 ", maxWrapped+1) + "id":                   {"more than 16 wrappers, env -S options", "Split or simplify"},
		"while read " + numbered("a%d ", 600) + "; do nmap $a1; done < lines.txt": {"more than 65536 values, where a while read counts", "Split or simplify"},
		"bash g*/x.sh":                      {`the script path "g*/x.sh" has a wildcard`, "write the directory out"},
		"nmap {a,\"b,c\"}":                  {`it expands the braces "{a,b,c}"`, "quoted brace or comma"},
		"source <(curl http://in.htb/x)":    {`runs "$(...)", whose name holds a $`, "to a file in the workspace"},
		"D=.; bash \"$D/out.sh\"":           {`runs "$D/out.sh", whose name holds a $`, "by a plain path"},
		"bash load.sh":                      {`it cannot read what "source" runs in load.sh`, "in a later call"},
		"arr=($(ls))":                       {`the array list that starts with "$(...)"`, "mapfile -t arr < <(ls)"},
		"id; declare -a arr=($x)":           {`the array list that starts with "$x"`, "arr=(\"$x\")"},
		"arr=(a\n$x)":                       {`the array list that starts with "$x"`, "arr=(\"$x\")"},
		"bash ifs.sh in.htb":                {`the host "$1" in ifs.sh before the command runs, because IFS is set here`, "Leave the IFS line out"},
		"IFS=,; T=in.htb; curl http://$T/":  {`because IFS is set here`, "write the host itself"},
		"bash var.sh; IFS=,":                {`the host of "http://$TARGET/" in var.sh`, "Write the host itself"},
		"bash close.sh":                     {`it has "nmap b" joined to the -`, "put a blank between them) in close.sh"},
		"bash list.sh":                      {`it has "#y" joined to the end of a list`, "in list.sh"},
		"bash math.sh":                      {`it has "(( nmap /x ))", where some shells run`, "let) in math.sh"},
		"bash key.sh":                       {`a subscript with the operator ";nmap b.c d]=1"`, "in key.sh"},
		"bash glob.sh":                      {`it has the pattern "@(a #b"`, "in glob.sh"},
		"bash end.sh":                       {`it has the end "EOF" of a heredoc`, "in end.sh"},
		"echo a > out.sh; bash out.sh":      {"runs out.sh and names it elsewhere too", "run it in the next"},
		"id\necho \"${x:-it's}\"":           {`leaves a quote`, "at \"echo \\\"${x:-it's}\\\"\" in line 2"},
		"id\ncat <<EOF | sort\nx\n":         {`leaves a quote`, `at "cat <<EOF | sort" in line 2`},
		"id; echo $(id \"a":                 {`leaves a quote`, `at "id; echo $(id \"a" in line 1`},
		"bash -c 'id\necho \"a'":            {`leaves a quote`, `at "echo \"a" in line 2 of the command line "id"`},
		"((id); id)\n((id); id)\n(( nmap b": {`leaves a quote`, `in line 3`},
		"T=$1; curl http://$T/ -o \"$X\"; curl http://in.htb": {`the host of "http://$T/"`, "Write the host itself"},
	} {
		msg := newShellCommand(t.Context(), cmd, ws).denial()
		for _, want := range wants {
			if !strings.Contains(msg, want) {
				t.Errorf("%.60q: %q does not say %q", cmd, msg, want)
			}
		}
		if len(msg) > 1100 {
			t.Errorf("%.60q: a message of %d bytes", cmd, len(msg))
		}
	}
}

func TestShownKeepsWholeCharacters(t *testing.T) {
	for n := range 5 {
		if got := shown(strings.Repeat("a", 56+n) + "\u00e4\u20ac\U0001f600x"); strings.Contains(got, `\x`) {
			t.Error(got)
		}
		if msg := unbalancedAt(strings.Repeat("\u20ac", 9)+strings.Repeat("a", n), 27+n).Error(); strings.Contains(msg, `\x`) {
			t.Error(msg)
		}
	}
}
