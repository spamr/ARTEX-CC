package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
)

func cmdWebPassword(args []string) {
	os.Exit(runWebPassword(args, os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

func runWebPassword(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("web-password", flag.ContinueOnError)
	dataDir := fs.String("data", ".", "data directory of the server")
	hashOnly := fs.Bool("hash", false, "print the bcrypt hash of the password, for the file "+webPasswordFileEnv+" names, and change nothing")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "error: web-password asks for the password, or reads it from stdin, and takes none as an argument, where other users can see it")
		return 2
	}
	if !*hashOnly && getenv(webPasswordFileEnv) != "" {
		fmt.Fprintf(stderr, "error: the web UI password comes from the file %s names: change that file and restart the server\n", webPasswordFileEnv)
		return 1
	}
	if !*hashOnly {
		if err := api.CheckServeUser(*dataDir); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	password, err := readNewWebPassword(stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if *hashOnly {
		hash, err := password.Hash()
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		fmt.Fprintln(stdout, hash)
		return 0
	}
	passwordFile, err := api.SetWebPassword(*dataDir, password)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintln(stdout, "The web UI password is set, and every web UI session has ended.")
	if passwordFile != "" {
		fmt.Fprintf(stderr, "warning: serve last took the password from %s. If %s is still set for it, the next start puts that one back: change the file as well.\n", passwordFile, webPasswordFileEnv)
	}
	return 0
}

func readNewWebPassword(stdin io.Reader, stderr io.Writer) (api.WebPassword, error) {
	f, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return api.ReadWebPassword(stdin)
	}
	var typed [2]string
	for i, prompt := range []string{"New web UI password (input hidden): ", "Repeat it: "} {
		fmt.Fprint(stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return api.WebPassword{}, err
		}
		typed[i] = string(b)
	}
	if typed[0] != typed[1] {
		return api.WebPassword{}, errors.New("the passwords do not match")
	}
	return api.ReadWebPassword(strings.NewReader(typed[0]))
}
