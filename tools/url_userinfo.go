package tools

import "github.com/SREsAreHumanToo/ARTEX-CC/internal/urlutil"

// URLAuthority returns the bounds of the authority in raw, which starts after
// "scheme://" or a leading "//". start is -1 when raw has no authority.
func URLAuthority(raw string) (start, end int) {
	return urlutil.URLAuthority(raw)
}

// SplitURLUserinfo removes the userinfo from raw and returns it separately.
func SplitURLUserinfo(raw string) (stripped, userinfo string, found bool) {
	return urlutil.SplitURLUserinfo(raw)
}

// RedactURLUserinfo returns raw without its userinfo.
func RedactURLUserinfo(raw string) string {
	return urlutil.RedactURLUserinfo(raw)
}
