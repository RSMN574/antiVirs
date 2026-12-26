#!/bin/bash
# Runs the Linux tests of a finished build: all of them, and next to them the one that needs few inotify watches.
# Run it as an ordinary user. Usage: run-linux-tests.sh [filter]
cd "$(dirname "$0")/AntiVirs.Linux.Tests" || exit 1
unset XDG_RUNTIME_DIR
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
unshare -U -r sh -c 'echo 20 > /proc/sys/user/max_inotify_watches && ANTIVIRS_FEW_WATCHES=1 exec dotnet test --no-build --filter RunningOutOfWatches' > /tmp/few-watches.$$ 2>&1 &
few=$!
dotnet test --no-build ${1:+--filter "$1"} --logger "console;verbosity=normal"; all=$?
wait $few; one=$?
echo "--- few watches (exit $one)"; tail -n 12 /tmp/few-watches.$$; rm -f /tmp/few-watches.$$
[ $all -eq 0 ] && [ $one -eq 0 ]
