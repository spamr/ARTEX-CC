package traffic

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func neverStop() bool { return false }

func scanned(src string) (out []string, left jsLeftOut) {
	_, left = scanJS([]byte(src), neverStop, func(u jsURL) {
		s := strings.TrimSpace(u.method + " " + u.value)
		if u.login {
			s += " (login)"
		}
		out = append(out, s)
	})
	return out, left
}

func TestScanJS(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"plain", `var a="/api/v1/users",b='/login';`, []string{"/api/v1/users", "/login"}},
		{"minified axios", `return(0,r.Z).post("/api/orders",e)}function u(){return o().delete('/api/cart')`, []string{"POST /api/orders", "DELETE /api/cart"}},
		{"upper-case helper is not a method", `x.forget("/a/b");$get("/c/d")`, []string{"/a/b", "/c/d"}},
		{"spaces in the call", "client.get(\n    '/api/me'\n)", []string{"GET /api/me"}},
		{"xhr", `n.open("PUT","/api/x",!0);n.open( 'get' , "rel/y" )`, []string{"PUT /api/x", "GET rel/y"}},
		{"fetch names no method", `fetch("/api/f",{method:"POST"})`, []string{"/api/f"}},
		{"jquery", `$.getJSON("list.php?all=1");$.ajax({url:"ajax/save.php",type:"POST"})`, []string{"GET list.php?all=1", "ajax/save.php"}},
		{"template", "fetch(`/api/users/${e.id}/orders?page=${n}`)", []string{"/api/users/{}/orders?page={}"}},
		{"template with a base", "a=`${process.env.API}/v2/items`", []string{"{}/v2/items"}},
		{"template with quotes and braces", "a=`/u/${t?\"x/y\":{a:'b'}.a}/z`", []string{"/u/{}/z"}},
		{"named base", `a="{baseUrl}/v2/items";b="/repos/{owner}/{repo}"`, []string{"{baseUrl}/v2/items", "/repos/{owner}/{repo}"}},
		{"concatenation", `"/api/users/"+e+"/orders"`, []string{"/api/users/{}", "{}/orders"}},
		{"babel concat", `"/api/users/".concat(e,"/orders")`, []string{"/api/users/{}", "{}/orders"}},
		{"chained concat", `"/u/".concat(f(e),"/o/").concat(t,"/x/",n)`, []string{"/u/{}", "{}/o/{}", "{}/x/{}"}},
		{"concat of lists", `["/a"].concat(["/b","/c"]);x.concat(y);z("/d")`, []string{"/a", "/b", "/c", "/d"}},
		{"absolute", `a="https://api.example.com/v1";b="wss://ws.example.com:8443/s";c="//cdn.example.com/x"`, []string{"https://api.example.com/v1", "wss://ws.example.com:8443/s", "//cdn.example.com/x"}},
		{"ipv6", `a="http://[::1]:8080/x";b="http://[fe80::a]/y";c="http://[::1]/@u"`, []string{"http://[::1]:8080/x", "http://[fe80::a]/y", "http://[::1]/@u"}},
		{"escaped JSON", `JSON.parse('{"a":"\/api\/x"}');JSON.parse("{\"b\":\"/api/y\"}");s="{\\\"c\\\":\\\"/api/z\\\"}"`, []string{"/api/x", "/api/y", "/api/z"}},
		{"unicode escapes", `a="\u002Fapi\x2Fq?a=1\u0026b=2"`, []string{"/api/q?a=1&b=2"}},
		{"hash route and query", `a="/#/admin";b="/?debug=1";c="/.well-known/x"`, []string{"/#/admin", "/?debug=1", "/.well-known/x"}},
		{"other scripts", `a="/раздел/новости";b="/搜索"`, []string{"/раздел/новости", "/搜索"}},
		{"after a regular expression with a quote", `a=/["']/g;b="/api/after";`, []string{"/api/after"}},
		{"after an apostrophe in a comment", "// don't\nb='/api/after2'", []string{"/api/after2"}},
		{"html in a string", `h="<a href='/profile/edit'>x</a>"`, []string{"/profile/edit"}},
		{"login", `a="https://bob:s3cret@db.example.com/x";b="//u:p@h.example.com/y";c="/go?u=ftp://u:p@h/z";d="https://medium.com/@user/a"`,
			[]string{"https://db.example.com/x (login)", "//h.example.com/y (login)", "/go?u=ftp://h/z (login)", "https://medium.com/@user/a"}},
		{"other forms of a login", `a="{scheme}//u:pw1@h.example.com/a";b="/go?u=https%3A%2F%2Fu%3Apw2%40h.example.com%2Fx";c="/x?next=//u:pw3@h.example.com/c";d="https://u:pw4"+"@h.example.com/d";e="https://u:pw/5@h.example.com/e";f="/go?u=https://u:p|w6@h/";g="https://u:p@w7@h.example.com/g";h="https://bob@h.example.com/h";i="http://[adm:pw8/x@h.example.com/";j="http://[a:b]pw9:z/@h/";k="http://u:p@[2001:db8::2]:80/@a";l="http://[u:pw10]/x@h/"`,
			[]string{"{scheme}//h.example.com/a (login)", "/go?u=https%3A%2F%2Fh.example.com%2Fx (login)", "/x?next=//h.example.com/c (login)", "https://… (login)", "https://… (login)", "/go?u=https://… (login)", "https://h.example.com/g (login)", "https://h.example.com/h (login)", "http://… (login)", "http://… (login)", "http://[2001:db8::2]:80/@a (login)", "http://… (login)"}},
		{"login without a scheme", `$.ajax({url:"u:pw1@h.example.com/x"});h='{"url":"u:pw2@h.example.com/'+x+'"}';h='<a href="'+b+'u:pw3@h.example.com/x">';fetch("users:lookup/a@b");fetch("mailto:a@b.c")`,
			[]string{"h.example.com/x (login)", "h.example.com/{} (login)", "users:lookup/a@b", "mailto:a@b.c"}},
		{"login before a long expression", "a=`https://u:pw${" + strings.Repeat("x", maxJSLiteral) + "}@h.example.com`", []string{"https://… (login)"}},
		{"no login", `a="http://localhost:3000/a";b="http://h:{port}/b";c="https://h:${1}/c";d="/go?u=http://h:80&m=joe@x.example&t=a:b";e="https://cdn.example.com//react@18/x";f="/go?u=https%3A%2F%2Fh%2Fa%40b"`,
			[]string{"http://localhost:3000/a", "http://h:{port}/b", "https://h:{}/c", "/go?u=http://h:80&m=joe@x.example&t=a:b", "https://cdn.example.com//react@18/x", "/go?u=https%3A%2F%2Fh%2Fa%40b"}},
		{"encoded and split logins", `a="/l?next=https%3A//user%3Apw1%40h.example.com/x";b="/l?next=https:%2F%2Fuser:pw2@h.example.com";c="/go?u=https%3A%2F%2Fuser%3Apw3's%40h.example.com";d="/go?u=https%3A%2F%2Fuser%3Apw4"+"%40h.example.com";fetch(p+"user:pw5@h.example.com/x");e="/go?u=https%253A%252F%252Fuser%253Apw6%2540h.example.com%252Fa";f="https:///user:pw7@h.example.com/x"`,
			[]string{"/l?next=https%3A//h.example.com/x (login)", "/l?next=https:%2F%2Fh.example.com (login)", "/go?u=https%3A%2F%2F… (login)", "/go?u=https%3A%2F%2F… (login)", "{}h.example.com/x (login)", "/go?u=https%253A%252F%252Fh.example.com%252Fa (login)", "https:///h.example.com/x (login)"}},
		{"no login in a nested URL", `a="/l?next=https%3A%2F%2Fexample.com%3Fuser%3Da%40b.com";b="https://s.x.com/a?r=https%253A%252F%252Fapp.x.com%253Femail%253Dj%2540x.com";c="https://s.x.com/a?r=https%3A%2F%2Fapp.x.com%3Fscope%3Dread%3Auser"+x;d="/t?text=https%3A%2F%2Fa.com%20via%20%40joe";e="/t?u=https%3A%2F%2Fa.com%26hint%3Dj%40x.com";f="/t?u=https%3A//a.com%3Fu%3Dj%40x.com"`,
			[]string{"/l?next=https%3A%2F%2Fexample.com%3Fuser%3Da%40b.com", "https://s.x.com/a?r=https%253A%252F%252Fapp.x.com%253Femail%253Dj%2540x.com", "https://s.x.com/a?r=https%3A%2F%2Fapp.x.com%3Fscope%3Dread%3Auser{}", "/t?text=https%3A%2F%2Fa.com%20via%20%40joe", "/t?u=https%3A%2F%2Fa.com%26hint%3Dj%40x.com", "/t?u=https%3A//a.com%3Fu%3Dj%40x.com"}},
		{"encoded characters in a login", `a="https://u:pw1%3F%2F%26%23x@h.example.com/a";b="/r?u=https%3A%2F%2Fa.example.com%2Fb%3Fv%3Dhttps%3A%2F%2Fu%3Apw2%40h.example.com";c="/r?u=https%3A%2F%2Fu%3Apw3%3Fq%40h.example.com"`,
			[]string{"https://h.example.com/a (login)", "/r?u=https%3A%2F%2Fa.example.com%2Fb%3Fv%3Dhttps%3A%2F%2Fh.example.com (login)", "/r?u=https%3A%2F%2F… (login)"}},
		{"verb after a base", "fetch(`${b}accounts:lookup${q}`);fetch(`${b}:batchGet${q}`);fetch(b+\"users:lookup?email=a@b.c\")", []string{"{}accounts:lookup{}", "{}:batchGet{}", "{}users:lookup?email=a@b.c"}},
		{"login after a variable scheme", "fetch(`${s}://ghp_pw1@h.example.com/a`);fetch(`${s}://u:pw2${p}`);fetch(`${s}//u:pw3@h.example.com`)", []string{"{}://h.example.com/a (login)", "{}://… (login)", "{}//h.example.com (login)"}},
		{"placeholder port", `a="http://localhost:PORT/api/x";b="/go?u=http://h.example.com:8080;v=1";e="http://h:PORT/u/"+i;c="/go?u=https%3A%2F%2Fh%3A80%2Fa%40b&x=1%2";d="/a%zz//b"`, []string{"http://localhost:PORT/api/x", "/go?u=http://h.example.com:8080;v=1", "http://h:PORT/u/{}", "/go?u=https%3A%2F%2Fh%3A80%2Fa%40b&x=1%2", "/a%zz//b"}},
		{"code in a string", `eval("x.post(\"/api/login\", d); x.get(\"api/me\"); fetch(B + \"/u/\" + id + \"/o\");n.open(\"PUT\",\"/p/q\")");JSON.parse("{\"url\":\"api/in\"}")`, []string{"POST /api/login", "GET api/me", "{}/u/{}", "{}/o", "PUT /p/q", "api/in"}},
		{"xhr with a base", `n.open("POST",e+"/login");n.open("GET", this.b + "api/x")`, []string{"POST {}/login", "GET {}api/x"}},
		{"calls in concat", `r.concat(t.get("/api/users"));"/x/".concat(enc("/b"));["/a"].concat("/b","/c")`, []string{"GET /api/users", "/x/{}", "/b", "/a", "/b", "/c"}},
		{"media type names as paths", `axios.post("image/upload",f);$.ajax({url:"application/save.php"});fetch("video/list?x=1")`, []string{"POST image/upload", "application/save.php", "video/list?x=1"}},
		{"long arguments of concat", `"/u/".concat(encodeURIComponent(e.organizationIdentifier),"/members");"/v/".concat(f(g(h(e.someLongIdentifierName.andAnotherOne))),"/a").concat(encodeURIComponent(e.organizationIdentifier),"/b").concat(t)`,
			[]string{"/u/{}", "{}/members", "/v/{}", "{}/a{}", "{}/b{}"}},
		{"an argument of concat of any length", `"/u/".concat(f(` + strings.Repeat(`{a:"/in",b:[1]},`, 2) + strings.Repeat("aaaa,", 20000) + `1),"/members");b="/after"`, []string{"/u/{}", "/in", "/in", "{}/members", "/after"}},
		{"code in the arguments of concat", `"/a/".concat(e["id"],"/b");"/a/".concat(t?")))":"(((",e.c,"/c");"/a/".concat(e.replace(/["')/]\/"/g,""),"/d");"/a/".concat(a/b,"/e",c/d);"/a/".concat(function(){return/"/.test(e)}(),"/f");"/a/".concat('\'\\',"/h");` + "\"/a/\".concat(`${`)`}(\"`,\"/g\")",
			[]string{"/a/{}", "{}/b", "/a/{}", "{}/c", "/a/{}", "{}/d", "/a/{}", "{}/e{}", "/a/{}", "{}/f", "/a/{}", "{}/h", "/a/{}", "{}/g"}},
		{"concat over lines", "\"/u/\"\n  .concat(\n  e, // the \"list's\n  /* ) */ \"/m\"\n)\n  .concat(t);a=\"/x\" + // )\n  b", []string{"/u/{}", "{}/m{}", "/x{}"}},
		{"comments in concat without an end", `"/u/".concat(e.a,//"/m");"/v/".concat(e.b,/*"/n");"/w/".concat(e.c,"/o")`, []string{"/u/{}", "{}/m", "/v/{}", "{}/n", "/w/{}", "{}/o"}},
		{"brackets in concat that do not fit", `"/u/".concat(e}],f({[),"/m");a="/b";"/w/".concat(e,"/o")`, []string{"/u/{}", "{}/m", "/b", "/w/{}", "{}/o"}},
		{"concat in concat", `"/u/".concat("/v/".concat(e,"/w"),"/x");"/u/".concat((t?"/a":"/b"),"/c");"/u/".concat(e,"/m")+"/n";"/u/".concat({a:"/o"},["/p"],"/q")`,
			[]string{"/u/{}", "{}/v/{}", "{}/w{}", "{}/x", "/u/{}", "{}/a", "{}/b{}", "{}/c", "/u/{}", "{}/m{}", "{}/n", "/u/{}", "/o", "/p", "{}/q"}},
		{"templates in concat", "\"/u/\".concat(`/a`,`\\`)`,\"/b\",`<a href=\"/c/`,e,`\">`);\"/l\"?.concat(e)", []string{"/u/{}", "{}/a{}", "{}/b{}", "/c/{}", "/l{}"}},
		{"slashes in concat", "\"/u/\".concat(/* a */ /\")/.test(e),\"/a\",/x/ / 2,\"/b\");\"/u/\".concat(function(){if(e)/\"/.test(e);\n}(),\"/c\")", []string{"/u/{}", "{}/a{}", "{}/b", "/u/{}", "{}/c"}},
		{"elements in concat", `x.concat(e["a"],"/m");"x".concat("[\"/a\",\"/b\"]",e)`, []string{"{}/m", "/a", "/b"}},
		{"html in code in a string", `eval("h='<a href=\"/x/'+e+'/y\">'")`, []string{"/x/{}", "{}/y"}},
		{"concat in a string", `eval(""/u/".concat(enc(e.organization, "a\"("),"/members")")`, []string{"/u/{}", "{}/members"}},
		{"concat of a list or its element", `["/a"].concat(x).concat("/b","/c");[].concat("/d",e);return["/e"].concat("/f");a[0].concat(e,"/g");f(e)["h"]?.concat("/i");x.concat(["/j"],"/k")`,
			[]string{"/a", "/b", "/c", "/d", "/e", "/f", "{}/g", "{}/i", "/j", "/k"}},
		{"space around plus", `"/u/"` + strings.Repeat(" ", 99) + "+e+" + strings.Repeat("\n", 99) + `"/x"`, []string{"/u/{}", "{}/x"}},
		{"html with parts filled in", `h='<a href="/admin/users/'+u.id+'/edit">';i="<a href='/b/"+u.id+"/edit' id='x'>";j="<a href=\"/c/"+u.id+"/edit\">";k='<a href="'+b+'/d" id="e">';l='<tr data-url="/f/'+a+'/g/'+b+'">'`,
			[]string{"/admin/users/{}", "{}/edit", "/b/{}", "{}/edit", "/c/{}", "{}/edit", "{}/d", "/f/{}", "{}/g/{}"}},
		{"html in concat", `'<a href="/a/'.concat(u.id,'/b/',e,'/c">');"<a href='/d/".concat(e,"'>");x.concat("<a href=\"/f/",e,"\">",["/g"].length);f.concat('<i id="/e/',e,'">')`, []string{"/a/{}", "{}/b/{}", "{}/c", "/d/{}", "/f/{}", "/g", "/e/{}"}},
		{"html in a template", "h=`<a href=\"/a/${t(\"x\")}/b\"><a href='/c/${e}/d'>`;i=`<a href=\"/e/`+e+`/f\">`;j=`<a href=\"/g/${t(\"" + strings.Repeat("x", maxJSInner) + "\")}/h\">`", []string{"/a/{}/b", "/c/{}/d", "/e/{}", "{}/f", "/g/{}…"}},
		{"relative paths in html", `'<form action="save.php?id='+e+'">';'<a href="users/list">';'<a href="edit.html#top">';'<a href="'+b+'admin/list">';o.href="a.JSON";f.action="../up"`, []string{"save.php?id={}", "users/list", "edit.html#top", "{}admin/list", "a.JSON", "../up"}},
		{"json with parts filled in", `'{"url":"/a/'+e+'/b","c":"'+d+'"}'`, []string{"/a/{}", "{}/b"}},
		{"html and text without a path", `'<a href="#top">';'<a href="#/x" class="a/b">';'<a href="javascript:go(1/2)">';'<a href="mailto:a@b.c?subject=x/y">';'<link type="text/css" href="text/css">';'<a href="'+u+'">';'</div>'+e+'</a>';'<br/>';x+'and/or "it"';src="foo";action="save";href="v1.2";"a".split('+')`, nil},
		{"a quote in text", `a='/say "hi"'+x;b="/it's"+x;c="/x' y"`, nil},
		{"long base", `this.http.get(this.configurationService.applicationSettings.baseUrl+"users/list");$.ajax({url:this.b+"api/x"})`, []string{"GET {}users/list", "{}api/x"}},
		{"list in concat", `x.concat(["/b","/c"])`, []string{"/b", "/c"}},
		{"expression without an end", `a="/x/${b";c="/y}z"`, []string{"/y}z"}},
		{"route groups", `a="/(auth)/login";b="/(.)photo/[id]";c="/x/[id]-[slug]";d="/(?:a)/b"`, []string{"/(auth)/login", "/(.)photo/[id]", "/x/[id]-[slug]"}},
		{"template over lines", "fetch(`/api/search?q=${q}\n  &n=1`)", []string{"/api/search?q={}…"}},
		{"spaces of other scripts", "a=\"/a?b=ignore\u00a0all\";b=\"/a?c=x\\u2003y\";c=\"/ignore\u2028all\"", []string{"/a?b=ignore…", "/a?c=x…"}},
		{"brackets after plus", `"/u/"+e+(t?"/edit":"/view")`, []string{"/u/{}", "/edit", "/view"}},
		{"regular expressions that end in a quote", `r=o.match(/"/g);return((r?.length??0)%2==0&&!r||b);if(/^'/.test(e)?a:b)c;x=/a\/[^"]*"/i,y=e;/\//g;return /\\"/gm.exec(e)?.[1];t=>/'/g;z=/b\/"/g.exec(e)?.[1];y="/api/x"`, []string{"/api/x"}},
		{"paths after a slash", `a=b/c+"/g/x";d=(e)/2+"/i";'</b><a href="/s)x">';f("/"+b+"/g)x","/x?/"+e+"/:id","/u.json",/a/,"/g.test/a");g(/"/);h("/m");/* a */k("/m.json");/* b */
"/s)y"`, []string{"{}/g/x", "{}/i", "/s)x", "{}/g)x", "/x?/{}", "{}/:id", "/u.json", "/g.test/a", "/m", "/m.json", "/s)y"}},
		{"not URLs", `"/","//","/*","/>","</div>","text/html","application/json","MM/DD/YYYY","./chunk-1","react/jsx-runtime","https://","/[a-z]+/x","/a b/c","//# sourceMappingURL=x","//comment","/g,","a/b","http://","/^x$/","data:image/png;base64,AA/BB"`, nil},
		{"code between quotes", "a=/[\"]/g,b=/[\"]/;c=/`{3,}/.exec(r)?.[0]??`x`;d=\"/Items(\"+e+\")\"", []string{"/Items({}"}},
		{"media type and plain key in a call", `h.get("text/html");m.get("users");`, nil},
		{"unfinished", `a="/api/open`, nil},
		{"unfinished template", "a=`/api/${x", []string{"/api/{}…"}},
		{"nested template", "e(`/api/users${q?`?q=${q}`:``}`);e(`/t/${a.map(e=>`x${e}`)}/m`)", []string{"/api/users{}", "/t/{}/m"}},
		{"templates in templates", "f(`/s?q=${e(t??``)}&types=a,b`);f(`/n/${a?`x${b?`{\\`}`:{c:1}.c}}`:2}/end`);f(`/many/${[" + strings.Repeat("`x`,", maxJSNested) + "]}/lost`)", []string{"/s?q={}&types=a,b", "/n/{}/end", "/many/{}…"}},
		{"template with a long expression", "a=`/api/long/${" + strings.Repeat("x", maxJSLiteral) + "}`", []string{"/api/long/{}…"}},
		{"base and relative path", "this.http.get(this.baseUrl+\"api/users\");h.post(`${this.b}api/x/${e}`);h.get(t + 'w/list');a+\"b/c\";f(a,b+\"b/c\")", []string{"GET {}api/users", "POST {}api/x/{}", "GET {}w/list"}},
		{"bare names", `$.post("login.php",d);$.ajax({url:"save.php"});axios.post("login",e);fetch("?action=delete");m.get("key");m.delete("key");x("?a=1")`, []string{"POST login.php", "save.php", "POST login", "?action=delete"}},
		{"named import", `(0,r.post)("/api/login",e);(0,r.get)("auth/me")`, []string{"POST /api/login", "GET auth/me"}},
		{"verb of another call", `log("get","/a/b");n.open("x","/c")`, []string{"/a/b", "/c"}},
		{"next.js routes", `{"/users/[id]":["static/x"],"/blog/[...slug]":[],"/[[...all]]":1,"/u/[user-id]/edit":1,"/x/[a-z]/":1}`, []string{"/users/[id]", "/blog/[...slug]", "/[[...all]]", "/u/[user-id]/edit"}},
		{"query with odd characters", `a="/search?q=hello world&x=1";b="/odata/Users?$filter=Name eq 'x'"`, []string{"/search?q=hello…", "/odata/Users?$filter=Name…"}},
		{"ends in a backslash", `a="/api/\`, nil},
		{"ends in an escape", `a="/api/\u00`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, _ := scanned(tc.src); !slices.Equal(got, tc.want) {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestScanJSCountsWhatItLeavesOut(t *testing.T) {
	t.Parallel()
	got, left := scanned(`a="/img/logo.PNG?v=2";b="https://x.example/f.woff2#i";c="/js/app.js";d="/` + strings.Repeat("a", maxJSURL) + `";e="/user/:id(\\d+)";f="/api is down";g="/a|b";h="/code b` + "\n" + `"`)
	if !slices.Equal(got, []string{"/js/app.js"}) || left != (jsLeftOut{static: 2, long: 1, odd: 3}) {
		t.Errorf("got %q, left %+v", got, left)
	}
	for _, unit := range []string{"a", `\u0061`} {
		if got, left := scanned(`"/` + strings.Repeat(unit, maxJSLiteral) + `"`); len(got) != 0 || left.long != 1 {
			t.Errorf("a string of many %s: got %q, left %+v", unit, got, left)
		}
	}
	for _, src := range []string{"`/a\nb`", `"/a b` + strings.Repeat("c", 2*maxJSLiteral) + `"`, `"/x/[a-z]+/y"`, "'/a\u2003b'"} {
		if got, left := scanned(src); len(got) != 0 || left.odd != 1 {
			t.Errorf("%.20q: got %q, left %+v", src, got, left)
		}
	}
	edge := "/" + strings.Repeat("a", maxJSURL-1)
	if got, left := scanned(`"` + edge + `"`); len(got) != 1 || left.long != 0 {
		t.Errorf("a URL of maxJSURL bytes was left out")
	}
}

// A target controls the script, so no input may take more than linear time.
func TestScanJSHostileInputIsFast(t *testing.T) {
	t.Parallel()
	const size = 512 << 10
	for _, unit := range []string{"`${", "`${`}", "\"${", "\"${}", "`/${'\"", "`/${``}", "`/a${`", "`/a${``}${", "`/a${{{", "\"/%2F%2F:", "\"//a:b@", "\"/?//a%3A//", "${`a`/1}", "`/${`a`/1}", "\"/a\"+", "'\\", "(\"/", "get(\"a/b\",", "open(\"get\",\"/a", "\"/a@\",", "\"{a}/b\"", "\"/\\u002f", "{", "\"/a b", "\"/a b'", "`/a|${", "\"/?a=//b:c", "\"/a%2F%2F%40\"", ".concat(\"/a\",", "\"" + strings.Repeat(" ", 200), "url:`{", "${href=\\\"{}.concat(return/}", ".concat(//", ".concat(/*", ".concat(,/[", "].concat(", ".concat([({", ".concat(a`${", "href=\"${", "'/a\"", "\\/\"/g)", "(/[(/[\"/g)", "\"/" + strings.Repeat("a", 3000)} {
		src := []byte(strings.Repeat(unit, size/len(unit)))
		start := time.Now()
		scanJS(src, neverStop, func(jsURL) {})
		// Less than 4 s with the race detector on a busy machine.
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%.20q repeated took %v", unit, d)
		} else {
			t.Logf("%.20q: %v", unit, d)
		}
	}
}

func TestScanJSStops(t *testing.T) {
	t.Parallel()
	for _, unit := range []string{`"/a";`, "x"} { // many strings and none
		src := []byte(strings.Repeat(unit, 1<<20/len(unit)))
		asked, found := 0, 0
		read, _ := scanJS(src, func() bool { asked++; return asked == 3 }, func(jsURL) { found++ })
		if asked != 3 || read <= 0 || read >= len(src) || found != strings.Count(string(src[:read+1]), `"/a"`) {
			t.Errorf("%q: asked %d times, read %d of %d, found %d", unit, asked, read, len(src), found)
		}
		if read, _ = scanJS(src, neverStop, func(jsURL) {}); read != len(src) {
			t.Errorf("%q: read %d of %d", unit, read, len(src))
		}
	}
}

func FuzzScanJS(f *testing.F) {
	f.Add("a=`/u/${t?\"x\":{a:'b'}.a}/z`+\"\\/x\\u002f\"")
	f.Fuzz(func(t *testing.T, src string) {
		scanJS([]byte(src), neverStop, func(u jsURL) {
			if u.value == "" || len(u.value) > maxJSURL || strings.ContainsAny(u.value, " \t\r\n\"'`<>\\") {
				t.Errorf("%q gave %q", src, u.value)
			}
		})
	})
}

func BenchmarkScanJS(b *testing.B) {
	var sb strings.Builder
	for i := 0; sb.Len() < 1<<20; i++ {
		fmt.Fprintf(&sb, `function a%d(e){return(0,r.Z).get("/api/v1/item%d/"+e,{h:"application/json",k:'x%d'})}`, i, i, i)
	}
	src := []byte(sb.String())
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		scanJS(src, neverStop, func(jsURL) {})
	}
}
