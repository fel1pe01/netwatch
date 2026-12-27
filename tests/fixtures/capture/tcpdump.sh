#!/bin/sh
# Stands in for tcpdump in tests/capture_tests.rs, which links it into a folder of its own.
# It notes its arguments and environment there; then, like tcpdump, it either fails with a
# message (error.txt) or writes packets (stream.pcap), notes that it has (written.txt) and waits
# until it is killed.
here=$(dirname "$0")
printf '%s\n' "$@" > "$here/args.txt"
env > "$here/env.txt"
if [ -f "$here/error.txt" ]; then
    cat "$here/error.txt" >&2
    exit 1
fi
cat "$here/stream.pcap"
: > "$here/written.txt"
exec sleep 60
