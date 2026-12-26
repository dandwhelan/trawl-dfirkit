#!/bin/sh
# Gets Trawl DFIR Kit and runs setup_ai.py, which sets up a model on this computer for the AI review.
# Linux and macOS:  sh install-trawl-ai.sh [--update] [options of setup_ai.py]
# It asks for no admin rights. Every choice and every question is in setup_ai.py.
set -eu

url=https://github.com/dandwhelan/trawl-dfirkit/archive/refs/heads/main.zip
home=${HOME:?}/.local/share/trawl-dfir-kit

say() { printf '%s\n' "$*"; }
stop() { say "$*" >&2; exit 1; }

update=
check=
remove=
n=$#
while [ "$n" -gt 0 ]; do
    a=$1
    shift
    n=$((n - 1))
    case $a in
        --update) update=1 ;;
        --check) check=1; set -- "$@" "$a" ;;
        --remove) remove=1; set -- "$@" "$a" ;;
        *) set -- "$@" "$a" ;;
    esac
done

command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null ||
    stop "Trawl needs Python 3.9 or later, as python3. Install it with your system's package manager (or from https://www.python.org/downloads/), then run this again."

# Run from a copy of the repository, that copy is used.
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ -f "$here/setup_ai.py" ] && [ -f "$here/backend/setup_ai.py" ]; then
    [ -z "$update" ] || say "This is your own copy of Trawl, so --update does nothing here. Update it with: git pull"
    exec python3 "$here/setup_ai.py" "$@"
fi

if [ ! -f "$home/setup_ai.py" ] || [ -n "$update" ]; then
    [ -z "$check" ] || { say "Trawl would be downloaded from $url into $home. Run without --check to do that. Nothing was changed."; exit 0; }
    [ -z "$remove" ] || { say "Trawl is not in $home, so there is nothing for this to take off."; exit 0; }
    [ ! -e "$home" ] || [ -f "$home/setup_ai.py" ] || stop "$home is there and is not a copy of Trawl. Move it away, then run this again."
    mkdir -p "$(dirname "$home")"
    work=$(mktemp -d "$home.new.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    say "Downloading Trawl from $url"
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' -fsSL -o "$work/trawl.zip" "$url" || stop "The download failed. Check the internet connection, or a proxy that refuses github.com."
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$work/trawl.zip" "$url" || stop "The download failed. Check the internet connection, or a proxy that refuses github.com."
    else
        stop "Neither curl nor wget is here to download with."
    fi
    # Unpacked beside the old copy and swapped in whole. A path that would lead out of the folder stops it.
    python3 -I - "$work/trawl.zip" "$work/out" <<'PY' || stop "The archive could not be unpacked. Nothing was changed."
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for name in z.namelist():
        parts = name.replace("\\", "/").split("/")
        if name.startswith(("/", "\\")) or ".." in parts or ":" in parts[0]:
            sys.exit("A path in the archive leads out of it: " + name[:200])
    z.extractall(sys.argv[2])
PY
    new=
    for d in "$work/out"/*; do
        [ -f "$d/setup_ai.py" ] && new=$d
    done
    [ -n "$new" ] || stop "The archive is not Trawl with setup_ai.py in it. Nothing was changed."
    if [ -e "$home" ]; then
        old=$home.previous.$(date +%Y%m%d-%H%M%S).$$
        mv "$home" "$old"
        say "The copy from before is kept in $old. Delete it when you like."
    fi
    mv "$new" "$home"
    rm -rf "$work"
    trap - EXIT
fi

exec python3 "$home/setup_ai.py" "$@"
