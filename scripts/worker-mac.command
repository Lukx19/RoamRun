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
