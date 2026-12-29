#!/bin/bash
# Test only the installer shortcut in a disposable home. No launchd or worker starts.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/Example Owner"
unset ZDOTDIR
export SHELL=/bin/zsh
app="$HOME/Library/Application Support/RoamRun Worker"
mkdir -p "$app"
printf '#!/bin/sh\necho first\n' > "$app/roamrunctl"
chmod 700 "$app/roamrunctl"
printf 'export KEEP_ME=yes\n' > "$HOME/.zshrc"
sed -n '/^install_terminal_command() {/,$p' scripts/worker-mac.command > "$work/shortcut"
source "$work/shortcut"
source "$work/shortcut"
test "$(grep -c 'RoamRun CLI' "$HOME/.zshrc")" = 1
export SHELL=/bin/bash
source "$work/shortcut"
for rc in .bash_profile .bashrc .zshrc; do
    (cd /; export PATH=/usr/bin:/bin
     source "$HOME/$rc"
     source "$HOME/$rc"
     test "$(roamrunctl --version)" = first
     test "$PATH" = "/usr/bin:/bin:$HOME/.local/bin"
     if [[ "$rc" = .zshrc ]]; then test "$KEEP_ME" = yes; fi)
done
if [[ -x /bin/zsh ]]; then
    (cd /; ZDOTDIR="$HOME" PATH=/usr/bin:/bin /bin/zsh -fic 'source "$HOME/.zshrc"; test "$(roamrunctl --version)" = first')
fi
printf '#!/bin/sh\necho second\n' > "$app/update"
chmod 700 "$app/update"
mv "$app/update" "$app/roamrunctl"
link="$HOME/.local/bin/roamrunctl"
test "$("$link")" = second
rm "$link"
echo preserve > "$link"
source "$work/shortcut"
test "$(cat "$link")" = preserve
