#!/bin/sh
here=$(dirname "$0")
. "$here/genesis.sh"

# The reader decides; the shell only maps its exit status to a result.
check() {
    evidence=$(python3 "$here/shared/observe.py" "$here/scenario.json" "$1" 2>&1)
    case $? in
        0) gate "$1" pass "$evidence" ;;
        10) gate "$1" fail "$evidence" ;;
        *) gate "$1" unknown "$evidence" ;;
    esac
}

check c1
check c2
check c3

finish
