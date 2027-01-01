package main

import (
	"fmt"
	"os"
)

func cmdCompletion(args []string) {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: artex-cc completion <bash|zsh|fish>")
		os.Exit(1)
	}
	switch args[0] {
	case "bash":
		fmt.Print(bashCompletion)
	case "zsh":
		fmt.Print(zshCompletion)
	case "fish":
		fmt.Print(fishCompletion)
	default:
		fmt.Fprintf(os.Stderr, "unsupported shell: %s (use bash, zsh, or fish)\n", args[0])
		os.Exit(1)
	}
}

const bashCompletion = `_artex_cc() {
    local cur prev commands
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    commands="serve init health tools identity web-info web-password wrapup traffic claude-account credentials assets version completion help"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )
        return 0
    fi

    case "${COMP_WORDS[1]}" in
        serve)
            COMPREPLY=( $(compgen -W "--stdio --pg --proxy --data --listen --web --debug --log-format --require-identity --version" -- "${cur}") )
            ;;
        init)
            COMPREPLY=( $(compgen -W "--goal --description --pg --data --version" -- "${cur}") )
            ;;
        health)
            COMPREPLY=( $(compgen -W "--pg --format --timeout" -- "${cur}") )
            ;;
        tools)
            COMPREPLY=( $(compgen -W "--json" -- "${cur}") )
            ;;
        web-info)
            COMPREPLY=( $(compgen -W "--data" -- "${cur}") )
            ;;
        web-password)
            COMPREPLY=( $(compgen -W "--data --hash" -- "${cur}") )
            ;;
        identity)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "issue rotate show proxy-tag" -- "${cur}") )
                return 0
            fi
            case "${COMP_WORDS[2]}" in
                issue)
                    COMPREPLY=( $(compgen -W "--data --name --ttl --format --url --bearer-env" -- "${cur}") )
                    ;;
                rotate)
                    COMPREPLY=( $(compgen -W "--data" -- "${cur}") )
                    ;;
                show)
                    COMPREPLY=( $(compgen -W "--data --format" -- "${cur}") )
                    ;;
                proxy-tag)
                    COMPREPLY=( $(compgen -W "--data --proxy" -- "${cur}") )
                    ;;
            esac
            ;;
        wrapup)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "signal" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --window)
                    COMPREPLY=( $(compgen -W "five_hour seven_day spend budget" -- "${cur}") )
                    return 0
                    ;;
                --level)
                    COMPREPLY=( $(compgen -W "none soft hard" -- "${cur}") )
                    return 0
                    ;;
            esac
            COMPREPLY=( $(compgen -W "--pg --data --window --level --utilization --used-percentage --resets-at --reason --source" -- "${cur}") )
            ;;
        traffic)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "purge" -- "${cur}") )
                return 0
            fi
            COMPREPLY=( $(compgen -W "--before --dry-run --pg --data --audit-dir" -- "${cur}") )
            ;;
        claude-account)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "add list status remove" -- "${cur}") )
                return 0
            fi
            case "${COMP_WORDS[2]}" in
                add)
                    COMPREPLY=( $(compgen -W "--data --claude-bin --email --console --sso --api-key" -- "${cur}") )
                    ;;
                list)
                    COMPREPLY=( $(compgen -W "--data --json" -- "${cur}") )
                    ;;
                status|remove)
                    COMPREPLY=( $(compgen -W "--data --claude-bin" -- "${cur}") )
                    ;;
            esac
            ;;
        credentials)
            if [[ ${COMP_CWORD} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "rekey" -- "${cur}") )
                return 0
            fi
            COMPREPLY=( $(compgen -W "--pg --data --dry-run" -- "${cur}") )
            ;;
        assets)
            case "${COMP_CWORD}" in
                2)
                    COMPREPLY=( $(compgen -W "set-aside" -- "${cur}") )
                    return 0
                    ;;
                3)
                    COMPREPLY=( $(compgen -W "show assign purge --pg" -- "${cur}") )
                    return 0
                    ;;
            esac
            case "${COMP_WORDS[3]}" in
                show)
                    COMPREPLY=( $(compgen -W "--logins --pg" -- "${cur}") )
                    ;;
                assign)
                    COMPREPLY=( $(compgen -W "--task --all --dry-run --pg" -- "${cur}") )
                    ;;
                purge)
                    COMPREPLY=( $(compgen -W "--all --dry-run --pg" -- "${cur}") )
                    ;;
            esac
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
            ;;
    esac
    return 0
}
complete -F _artex_cc artex-cc
`

const zshCompletion = `#compdef artex-cc

_artex_cc() {
    local -a commands
    commands=(
        'serve:Start the MCP tool server'
        'init:Initialize a new engagement'
        'health:Check PostgreSQL connectivity'
        'tools:List the MCP tool catalog'
        'identity:Issue, rotate or inspect client identity tokens'
        'web-info:Show the web UI URL and how to log in'
        'web-password:Set the web UI password from a prompt or stdin'
        'wrapup:Send a usage-limit wrap-up signal'
        'traffic:Purge recorded traffic older than a date'
        'claude-account:Add, list, check or remove Claude accounts'
        'credentials:Re-encrypt stored passwords and API keys'
        'assets:List, assign or delete asset logins an upgrade set aside'
        'version:Print version'
        'completion:Generate shell completion script'
        'help:Show usage information'
    )

    _arguments -C \
        '1:command:->command' \
        '*::arg:->args'

    case $state in
        command)
            _describe -t commands 'artex-cc command' commands
            ;;
        args)
            case $words[1] in
                serve)
                    _arguments \
                        '--stdio[Use stdio transport instead of HTTP]' \
                        '--pg[PostgreSQL connection string]:dsn:' \
                        '--proxy[Start recording proxy on ADDR]:addr:' \
                        '--data[Data directory]:dir:_files -/' \
                        '--listen[HTTP listen address]:addr:' \
                        '--web[Enable web UI and REST API]' \
                        '--debug[Enable debug-level logging]' \
                        '--log-format[Server log format]:format:(text json)' \
                        '--require-identity[Refuse intent claims without a verified identity]' \
                        '--version[Print version and exit]'
                    ;;
                init)
                    _arguments \
                        '--goal[Engagement goal]:goal:' \
                        '--description[Target description]:desc:' \
                        '--pg[PostgreSQL connection string]:dsn:' \
                        '--data[Data directory]:dir:_files -/' \
                        '--version[Print version and exit]'
                    ;;
                health)
                    _arguments \
                        '--pg[PostgreSQL connection string]:dsn:' \
                        '--format[Output format]:format:(text json)' \
                        '--timeout[Health check timeout]:duration:'
                    ;;
                tools)
                    _arguments '--json[Print JSON]'
                    ;;
                web-info)
                    _arguments '--data[Data directory]:dir:_files -/'
                    ;;
                web-password)
                    _arguments \
                        '--data[Data directory]:dir:_files -/' \
                        '--hash[Print the bcrypt hash and change nothing]'
                    ;;
                identity)
                    _arguments -C \
                        '1:identity command:((issue\:"Print a signed identity token" rotate\:"Replace identity.key, invalidating every token" show\:"Print the key ID or inspect a token" proxy-tag\:"Print a proxy URL that tags traffic with a label"))' \
                        '*::arg:->identity_args'
                    case $words[1] in
                        issue)
                            _arguments \
                                '--data[Data directory]:dir:_files -/' \
                                '--name[Identity name]:name:' \
                                '--ttl[Token lifetime, at most 30d]:duration:' \
                                '--format[Output format]:format:(token header claude-json)' \
                                '--url[MCP endpoint URL for claude-json]:url:' \
                                '--bearer-env[Environment variable holding the bearer token]:var:'
                            ;;
                        rotate)
                            _arguments '--data[Data directory]:dir:_files -/'
                            ;;
                        show)
                            _arguments \
                                '--data[Data directory]:dir:_files -/' \
                                '--format[Output format]:format:(text json)' \
                                '1:token (- reads stdin):'
                            ;;
                        proxy-tag)
                            _arguments \
                                '--data[Data directory]:dir:_files -/' \
                                '--proxy[host:port clients reach the proxy at]:addr:' \
                                '1:label:'
                            ;;
                    esac
                    ;;
                wrapup)
                    _arguments -C \
                        '1:wrapup command:((signal\:"Set or clear one automatic wrap-up window"))' \
                        '*::arg:->wrapup_args'
                    case $words[1] in
                        signal)
                            _arguments \
                                '--pg[PostgreSQL connection string]:dsn:' \
                                '--data[Data directory]:dir:_files -/' \
                                '--window[Usage window]:window:(five_hour seven_day spend budget)' \
                                '--level[Level to set]:level:(none soft hard)' \
                                '--utilization[Fraction of the window used, 0 to 1]:fraction:' \
                                '--used-percentage[Percentage of the window used, 0 to 100]:percent:' \
                                '--resets-at[Reset time, epoch seconds or RFC 3339]:time:' \
                                '--reason[Reason agents see]:reason:' \
                                '--source[What sent the signal]:source:'
                            ;;
                    esac
                    ;;
                traffic)
                    _arguments -C \
                        '1:traffic command:((purge\:"Delete traffic recorded before a date, except what is cited as evidence"))' \
                        '*::arg:->traffic_args'
                    case $words[1] in
                        purge)
                            _arguments \
                                '--before[Date (midnight UTC) or RFC 3339 time]:time:' \
                                '--dry-run[Print what would be deleted and kept]' \
                                '--pg[PostgreSQL connection string]:dsn:' \
                                '--data[Data directory]:dir:_files -/' \
                                '--audit-dir[Audit log directory]:dir:_files -/'
                            ;;
                    esac
                    ;;
                claude-account)
                    _arguments -C \
                        '1:claude-account command:((add\:"Add an account" list\:"List the accounts" status\:"Check account logins" remove\:"Sign an account out and remove it"))' \
                        '*::arg:->claude_account_args'
                    case $words[1] in
                        add)
                            _arguments \
                                '--data[Data directory]:dir:_files -/' \
                                '--claude-bin[Path to the claude CLI]:path:_files' \
                                '--email[Email address for the login page]:email:' \
                                '--console[Sign in to an Anthropic Console account]' \
                                '--sso[Sign in with SSO]' \
                                '--api-key[Store a Console API key read from stdin]' \
                                '1:label:'
                            ;;
                        list)
                            _arguments \
                                '--data[Data directory]:dir:_files -/' \
                                '--json[Print JSON]'
                            ;;
                        status|remove)
                            _arguments \
                                '--data[Data directory]:dir:_files -/' \
                                '--claude-bin[Path to the claude CLI]:path:_files' \
                                '1:account id:'
                            ;;
                    esac
                    ;;
                credentials)
                    _arguments -C \
                        '1:credentials command:((rekey\:"Encrypt every stored secret with ARTEX_CREDENTIAL_KEY"))' \
                        '*::arg:->credentials_args'
                    case $words[1] in
                        rekey)
                            _arguments \
                                '--pg[PostgreSQL connection string]:dsn:' \
                                '--data[Data directory]:dir:_files -/' \
                                '--dry-run[Count without changing anything]'
                            ;;
                    esac
                    ;;
                assets)
                    _arguments -C \
                        '1:assets command:((set-aside\:"List what an upgrade set aside"))' \
                        '*::arg:->assets_args'
                    [[ $words[1] == set-aside ]] || return
                    _arguments -C \
                        '--pg[PostgreSQL connection string]:dsn:' \
                        '1:set-aside command:((show\:"Print the details of an entry" assign\:"Give entries to an engagement" purge\:"Delete entries for good"))' \
                        '*::arg:->set_aside_args'
                    case $words[1] in
                        show)
                            _arguments \
                                '--logins[Print the logins too]' \
                                '--pg[PostgreSQL connection string]:dsn:' \
                                '1:entry id:'
                            ;;
                        assign)
                            _arguments \
                                '--task[Engagement to give them to]:engagement id:' \
                                '--all[Assign every entry that lists the engagement]' \
                                '--dry-run[Check and count without changing anything]' \
                                '--pg[PostgreSQL connection string]:dsn:' \
                                '*:entry id:'
                            ;;
                        purge)
                            _arguments \
                                '--all[Delete every entry]' \
                                '--dry-run[Print what would be deleted]' \
                                '--pg[PostgreSQL connection string]:dsn:' \
                                '*:entry id:'
                            ;;
                    esac
                    ;;
                completion)
                    _arguments '1:shell:(bash zsh fish)'
                    ;;
            esac
            ;;
    esac
}

_artex_cc "$@"
`

const fishCompletion = `complete -c artex-cc -e
complete -c artex-cc -n '__fish_use_subcommand' -a serve -d 'Start the MCP tool server'
complete -c artex-cc -n '__fish_use_subcommand' -a init -d 'Initialize a new engagement'
complete -c artex-cc -n '__fish_use_subcommand' -a health -d 'Check PostgreSQL connectivity'
complete -c artex-cc -n '__fish_use_subcommand' -a tools -d 'List the MCP tool catalog'
complete -c artex-cc -n '__fish_seen_subcommand_from tools' -l json -d 'Print JSON'
complete -c artex-cc -n '__fish_use_subcommand' -a version -d 'Print version'
complete -c artex-cc -n '__fish_use_subcommand' -a completion -d 'Generate shell completion script'
complete -c artex-cc -n '__fish_use_subcommand' -a help -d 'Show usage information'

complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l stdio -d 'Use stdio transport instead of HTTP'
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l pg -d 'PostgreSQL connection string' -r
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l proxy -d 'Start recording proxy on ADDR' -r
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l listen -d 'HTTP listen address' -r
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l web -d 'Enable web UI and REST API'
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l debug -d 'Enable debug-level logging'
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l log-format -d 'Server log format (text or json)' -r -a 'text json'
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l require-identity -d 'Refuse intent claims without a verified identity'
complete -c artex-cc -n '__fish_seen_subcommand_from serve' -l version -d 'Print version and exit'

complete -c artex-cc -n '__fish_seen_subcommand_from init' -l goal -d 'Engagement goal' -r
complete -c artex-cc -n '__fish_seen_subcommand_from init' -l description -d 'Target description' -r
complete -c artex-cc -n '__fish_seen_subcommand_from init' -l pg -d 'PostgreSQL connection string' -r
complete -c artex-cc -n '__fish_seen_subcommand_from init' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from init' -l version -d 'Print version and exit'

complete -c artex-cc -n '__fish_seen_subcommand_from health' -l pg -d 'PostgreSQL connection string' -r
complete -c artex-cc -n '__fish_seen_subcommand_from health' -l format -d 'Output format (text or json)' -r -a 'text json'
complete -c artex-cc -n '__fish_seen_subcommand_from health' -l timeout -d 'Health check timeout' -r

complete -c artex-cc -n '__fish_use_subcommand' -a web-info -d 'Show the web UI URL and how to log in'
complete -c artex-cc -n '__fish_seen_subcommand_from web-info' -l data -d 'Data directory' -r -F

complete -c artex-cc -n '__fish_use_subcommand' -a web-password -d 'Set the web UI password from a prompt or stdin'
complete -c artex-cc -n '__fish_seen_subcommand_from web-password' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from web-password' -l hash -d 'Print the bcrypt hash and change nothing'

complete -c artex-cc -n '__fish_use_subcommand' -a identity -d 'Issue, rotate or inspect client identity tokens'
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and not __fish_seen_subcommand_from issue rotate show proxy-tag' -a issue -d 'Print a signed identity token'
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and not __fish_seen_subcommand_from issue rotate show proxy-tag' -a rotate -d 'Replace identity.key, invalidating every token'
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and not __fish_seen_subcommand_from issue rotate show proxy-tag' -a show -d 'Print the key ID or inspect a token'
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and not __fish_seen_subcommand_from issue rotate show proxy-tag' -a proxy-tag -d 'Print a proxy URL that tags traffic with a label'
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from issue rotate show proxy-tag' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from proxy-tag' -l proxy -d 'host:port clients reach the proxy at' -r
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from issue' -l name -d 'Identity name' -r
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from issue' -l ttl -d 'Token lifetime, at most 30d' -r
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from issue' -l format -d 'Output format' -r -a 'token header claude-json'
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from issue' -l url -d 'MCP endpoint URL for claude-json' -r
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from issue' -l bearer-env -d 'Environment variable holding the bearer token' -r
complete -c artex-cc -n '__fish_seen_subcommand_from identity; and __fish_seen_subcommand_from show' -l format -d 'Output format (text or json)' -r -a 'text json'

complete -c artex-cc -n '__fish_use_subcommand' -a wrapup -d 'Send a usage-limit wrap-up signal'
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and not __fish_seen_subcommand_from signal' -a signal -d 'Set or clear one automatic wrap-up window'
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l pg -d 'PostgreSQL connection string' -r
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l window -d 'Usage window' -r -a 'five_hour seven_day spend budget'
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l level -d 'Level to set' -r -a 'none soft hard'
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l utilization -d 'Fraction of the window used, 0 to 1' -r
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l used-percentage -d 'Percentage of the window used, 0 to 100' -r
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l resets-at -d 'Reset time, epoch seconds or RFC 3339' -r
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l reason -d 'Reason agents see' -r
complete -c artex-cc -n '__fish_seen_subcommand_from wrapup; and __fish_seen_subcommand_from signal' -l source -d 'What sent the signal' -r

complete -c artex-cc -n '__fish_use_subcommand' -a traffic -d 'Purge recorded traffic older than a date'
complete -c artex-cc -n '__fish_seen_subcommand_from traffic; and not __fish_seen_subcommand_from purge' -a purge -d 'Delete traffic recorded before a date, except what is cited as evidence'
complete -c artex-cc -n '__fish_seen_subcommand_from traffic; and __fish_seen_subcommand_from purge' -l before -d 'Date (midnight UTC) or RFC 3339 time' -r
complete -c artex-cc -n '__fish_seen_subcommand_from traffic; and __fish_seen_subcommand_from purge' -l dry-run -d 'Print what would be deleted and kept'
complete -c artex-cc -n '__fish_seen_subcommand_from traffic; and __fish_seen_subcommand_from purge' -l pg -d 'PostgreSQL connection string' -r
complete -c artex-cc -n '__fish_seen_subcommand_from traffic; and __fish_seen_subcommand_from purge' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from traffic; and __fish_seen_subcommand_from purge' -l audit-dir -d 'Audit log directory' -r -F

complete -c artex-cc -n '__fish_use_subcommand' -a claude-account -d 'Add, list, check or remove Claude accounts'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and not __fish_seen_subcommand_from add list status remove' -a add -d 'Add an account'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and not __fish_seen_subcommand_from add list status remove' -a list -d 'List the accounts'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and not __fish_seen_subcommand_from add list status remove' -a status -d 'Check account logins'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and not __fish_seen_subcommand_from add list status remove' -a remove -d 'Sign an account out and remove it'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and __fish_seen_subcommand_from add list status remove' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and __fish_seen_subcommand_from add status remove' -l claude-bin -d 'Path to the claude CLI' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and __fish_seen_subcommand_from add' -l email -d 'Email address for the login page' -r
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and __fish_seen_subcommand_from add' -l console -d 'Sign in to an Anthropic Console account'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and __fish_seen_subcommand_from add' -l sso -d 'Sign in with SSO'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and __fish_seen_subcommand_from add' -l api-key -d 'Store a Console API key read from stdin'
complete -c artex-cc -n '__fish_seen_subcommand_from claude-account; and __fish_seen_subcommand_from list' -l json -d 'Print JSON'

complete -c artex-cc -n '__fish_use_subcommand' -a credentials -d 'Re-encrypt stored passwords and API keys'
complete -c artex-cc -n '__fish_seen_subcommand_from credentials; and not __fish_seen_subcommand_from rekey' -a rekey -d 'Encrypt every stored secret with ARTEX_CREDENTIAL_KEY'
complete -c artex-cc -n '__fish_seen_subcommand_from credentials; and __fish_seen_subcommand_from rekey' -l pg -d 'PostgreSQL connection string' -r
complete -c artex-cc -n '__fish_seen_subcommand_from credentials; and __fish_seen_subcommand_from rekey' -l data -d 'Data directory' -r -F
complete -c artex-cc -n '__fish_seen_subcommand_from credentials; and __fish_seen_subcommand_from rekey' -l dry-run -d 'Count without changing anything'

complete -c artex-cc -n '__fish_use_subcommand' -a assets -d 'List, assign or delete asset logins an upgrade set aside'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and not __fish_seen_subcommand_from set-aside' -a set-aside -d 'List what an upgrade set aside'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from set-aside; and not __fish_seen_subcommand_from show assign purge' -a show -d 'Print the details of an entry'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from set-aside; and not __fish_seen_subcommand_from show assign purge' -a assign -d 'Give entries to an engagement'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from set-aside; and not __fish_seen_subcommand_from show assign purge' -a purge -d 'Delete entries for good'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from set-aside' -l pg -d 'PostgreSQL connection string' -r
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from show' -l logins -d 'Print the logins too'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from assign' -l task -d 'Engagement to give them to' -r
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from assign' -l all -d 'Assign every entry that lists the engagement'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from purge' -l all -d 'Delete every entry'
complete -c artex-cc -n '__fish_seen_subcommand_from assets; and __fish_seen_subcommand_from assign purge' -l dry-run -d 'Only print what would be done'

complete -c artex-cc -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'
`
