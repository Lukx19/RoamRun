#!/bin/bash
# Optional preflight at user login. The worker starts even when offline.
set -eu
umask 077
app="$HOME/Library/Application Support/RoamRun Worker"
bin="$app/roamrunctl"
plist="$HOME/Library/LaunchAgents/eu.roamrun.worker.plist"
case "$(uname -m)" in
  x86_64) arch=macos-x64 ;;
  arm64) arch=macos-arm64 ;;
  *) exit 1 ;;
esac
stage() (
 set -eu
 local check="$1"
 local channel='https://raw.githubusercontent.com/Lukx19/RoamRun/build/worker-channel/updates'
 work="$(mktemp -d "$app/verify.XXXXXX")"
 trap 'rm -rf "$work"' EXIT
 cd "$work"
 cat >key.pem <<'KEY'
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAtP13dsBvjfYLkH8JqIBV
eS+ZKnySR68Ihc0VZVNYnMuUNUQFVGlVk80EJabhkPHO+gXAQ3Ee5wG9NGTnvrEq
qoIwHU6BXRXuVCPVNkuJXwc3VNNEzNuxXbOv5ltu66vRBrDly62n7Bg1E+ZRjNU4
xaDtxeQ3hgdtxTOiR4dnBfP+vO2DzZuNet1UD3dSIeo5IlczpZZURp5DEmAzbK3Q
a0+ycSVBM44/LmqdHOrQbcao2fxc3HklHDH7HHoX2I4CV5whYqwAQj7zNBPes0A3
/sqYgsA40YHVJvYw9ncTZMwuATDtWfHNBNrLzoY9TLD0N8baGMtdH+tW/rYqH8hy
AB8Pnxnr6Fif3zgZhnJ0eK2GBefb+LAVBQNpVE0q64ejpxHUnwCILY/kyqYbg7Gc
0EduUGrfPmBXZEwNdBocan8d3Dz70JweaFGnR2l0AghV8eA7bUCmC+YMA3qiNCfR
PhLy0HACYcNacWX1Ys/zs3xpGdsUWuSUcrBcWYdmX3adAgMBAAE=
-----END PUBLIC KEY-----
KEY
 download(){ /usr/bin/curl -q --proto '=https' --proto-redir '=https' --connect-timeout 4 --max-time 25 -fsSL -o "$2" "$1"; }
 download "$channel/catalog.txt" catalog
 download "$channel/catalog.sig" sig64
 /usr/bin/openssl base64 -d -A -in sig64 -out sig
 /usr/bin/openssl dgst -sha256 -verify key.pem -signature sig catalog >/dev/null
 read -r sequence tag platform archive_hash exe_hash < <(awk -v a="$arch" '$3==a {print;exit}' catalog)
 [[ $sequence =~ ^[1-9][0-9]{0,8}$ && $tag =~ ^v[0-9.]+-zt\.[0-9]+$ && $platform = "$arch" ]] || exit 1
 [[ $archive_hash =~ ^[0-9a-f]{64}$ && $exe_hash =~ ^[0-9a-f]{64}$ ]] || exit 1
 prior=2
 if [[ -f "$app/sequence" ]]; then prior=$(cat "$app/sequence"); fi
 [[ $prior =~ ^[1-9][0-9]{0,8}$ ]] || exit 1
 if [[ $check == no && $sequence -le $prior ]]; then exit 0; fi
 pkg="roamrunctl-zt-$arch"
 download "https://github.com/Lukx19/RoamRun/releases/download/$tag/$pkg.tar.gz" archive
 printf '%s  archive\n' "$archive_hash" | /usr/bin/shasum -a 256 -c - >/dev/null
 /usr/bin/tar -xOzf archive "$pkg/roamrunctl" >new
 printf '%s  new\n' "$exe_hash" | /usr/bin/shasum -a 256 -c - >/dev/null
 chmod 700 new
 if [[ "$arch" == macos-arm64 ]]; then /usr/bin/codesign --verify --strict new; fi
 if [[ $check == yes ]]; then echo "Verified $tag $arch"; exit 0; fi
 cp -p "$bin" previous
 mv -f previous "$app/roamrunctl.previous"
 mv -f new "$bin"
 echo "$sequence" >seq
 mv -f seq "$app/sequence"
)
case "$1" in
 --check) mkdir -p "$app"; stage yes ;;
 --enable|--disable)
   test -f "$plist" && test -x "$bin" || exit 1
   test "$(/usr/bin/plutil -extract Label raw "$plist")" = eu.roamrun.worker
   tmp=$(mktemp "$plist.XXXXXX")
   cp "$plist" "$tmp"
   /usr/bin/plutil -replace ProgramArguments -array "$tmp"
   if [[ $1 == --enable ]]; then
     install -m 700 "$0" "$app/update.command"
     /usr/bin/plutil -insert ProgramArguments.0 -string "$app/update.command" "$tmp"
     /usr/bin/plutil -insert ProgramArguments.1 -string --login "$tmp"
   else
     /usr/bin/plutil -insert ProgramArguments.0 -string "$bin" "$tmp"
     /usr/bin/plutil -insert ProgramArguments.1 -string worker "$tmp"
     /usr/bin/plutil -insert ProgramArguments.2 -string run "$tmp"
   fi
   plutil -lint "$tmp"
   mv "$tmp" "$plist"
   echo "Changed for next login only."
   ;;
 --login)
   if /usr/bin/pgrep -f -x "$bin worker run" >/dev/null; then exit 0; fi
   set +e
   stage no
   set -e
   exec "$bin" worker run ;;
 *) echo "Use --check, --enable or --disable"; exit 2 ;;
esac
