#!/bin/bash
set -eu
umask 077
cd "$(dirname "$0")"
app="$HOME/Library/Application Support/RoamRun Worker"
plist="$HOME/Library/LaunchAgents/eu.roamrun.worker.plist"
domain="gui/$(id -u)"
registration="$HOME/.config/roamrunctl/worker/server.json"
if [[ ! -f "$registration" && ! -f ./roamrun.json ]]; then
    echo "Download and extract your computer's private ZIP from the dashboard. Keep roamrun.json beside this launcher." >&2
    exit 1
fi
mkdir -p "$app" "$HOME/Library/LaunchAgents"
if [[ -f "$plist" ]]; then launchctl bootout "$domain/eu.roamrun.worker" 2>/dev/null || true; fi
install -m 700 ./roamrunctl "$app/new"
mv -f "$app/new" "$app/roamrunctl"
if [[ ! -f "$registration" ]]; then
    "$app/roamrunctl" worker code --profile ./roamrun.json
fi
temp="$(mktemp "$plist.XXXXXX")"
plutil -create xml1 "$temp"
plutil -insert Label -string eu.roamrun.worker "$temp"
plutil -insert ProgramArguments -array "$temp"
plutil -insert ProgramArguments.0 -string "$app/roamrunctl" "$temp"
plutil -insert ProgramArguments.1 -string worker "$temp"
plutil -insert ProgramArguments.2 -string run "$temp"
plutil -insert RunAtLoad -bool YES "$temp"
plutil -insert KeepAlive -dict "$temp"
plutil -insert KeepAlive.SuccessfulExit -bool NO "$temp"
plutil -insert ThrottleInterval -integer 30 "$temp"
plutil -insert EnvironmentVariables -dict "$temp"
plutil -insert EnvironmentVariables.PATH -string "$PATH" "$temp"
plutil -lint "$temp"
mv "$temp" "$plist"
launchctl bootstrap "$domain" "$plist"
echo "Worker installed for this login. Check your dashboard."

# Keep the command pointed at the stable per-user installation across upgrades.
install_terminal_command() {
    local bin="$HOME/.local/bin" link="$HOME/.local/bin/roamrunctl"
    mkdir -p "$bin" || return 1
    if [[ -e "$link" || -L "$link" ]]; then
        [[ -L "$link" && "$(readlink "$link")" == "$app/roamrunctl" ]] || return 1
    else
        ln -s "$app/roamrunctl" "$link" || return 1
    fi
    case "${SHELL:-}" in
        */zsh)
            add_terminal_path "${ZDOTDIR:-$HOME}/.zshrc" || return 1 ;;
        */bash)
            local login="$HOME/.bash_profile"
            if [[ ! -e "$login" ]]; then
                if [[ -e "$HOME/.bash_login" ]]; then login="$HOME/.bash_login"
                elif [[ -e "$HOME/.profile" ]]; then login="$HOME/.profile"
                fi
            fi
            add_terminal_path "$login" && add_terminal_path "$HOME/.bashrc" || return 1 ;;
        *) echo "Include $bin in your shell PATH to use roamrunctl." ;;
    esac
    echo "Open a new terminal and run roamrunctl --version."
}

add_terminal_path() {
    local file="$1"
    local entry='case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$PATH:$HOME/.local/bin" ;; esac # RoamRun CLI'
    [[ ! -L "$file" && ( ! -e "$file" || ( -f "$file" && -O "$file" ) ) ]] || return 1
    if [[ -f "$file" ]] && grep -Fqx "$entry" "$file"; then return 0; fi
    printf '\n%s\n' "$entry" >> "$file"
}

install_terminal_command || echo "Terminal shortcut skipped. Check your existing ~/.local/bin/roamrunctl and shell configuration." >&2
