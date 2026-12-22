#!/bin/sh
#
# What the PAM helper process does when something goes wrong, and what it
# keeps open while nothing does.
#
# usage: ci/helper.sh <nginx binary>
#
#     HELPER_PORT    nginx, 18600 by default
#     HELPER_SLACK   seconds added to every upper bound, 3 by default;
#                    more under valgrind
#
# Set PAM_LOAD_MODULE to the path of ngx_http_auth_pam_module.so to test a
# loadable build, and PAM_WRAPPER to a command nginx is started under, such
# as valgrind with its options; it is split on blanks.
#
# One worker with auth_pam_helper on and auth_pam_queue 1, and three PAM
# services of this script's own, each starting with pam_exec on a script
# in this run's work directory that marks the moment the stack is entered:
#
#   quick  pam_permit, at once
#   slow   two seconds of sleep, then pam_permit, auth_pam_timeout 20s
#   hang   thirty seconds of sleep, auth_pam_timeout 2s
#
# The hang script writes its own pid before it becomes the sleep, so the
# test knows the process the PAM stack started and can tell when it is
# gone.  It has to look at that pid: Linux-PAM's pam_exec puts what it
# runs into a session of its own, which killing the helper's process
# group does not reach.  Every wait is on a state, with a bound, never a
# bare sleep.
#
# The cases, in this order, each on the helper the case before left:
#
#   what the helper holds   its own session and process group, not the
#                           worker's child, the title it gives itself,
#                           descriptors 0 to 3 and nothing else, and none
#                           of them the listening socket the worker has
#   deadline                a hanging stack answers 503 after about two
#                           seconds, the helper and the sleep it started
#                           are gone, a new helper answers the next login
#   restarts held back      a second failure in a row waits a second before
#                           the next helper is started; a login that comes
#                           meanwhile waits for it and gets in
#   queue                   one login in the helper, one waiting, and the
#                           next two refused with 503 while the first is
#                           still inside the stack; /alive is not held
#   client hangs up         the helper working on the abandoned login is
#                           killed at its deadline, sleep and all
#   helper killed           from outside: the worker sees it go and starts
#                           another one
#   reload                  in the middle of a hanging login: the login
#                           gets its 503 from the old worker, the old
#                           worker, its helper and the sleep are gone, the
#                           new worker has a helper of its own
#   worker killed           from outside, while its helper is idle: the
#                           helper sees the socket close and leaves
#   stop                    in the middle of a hanging login: nginx, the
#                           helper and the sleep are gone
#
# Has to run as root, to write the three service files.  What it changes on
# the machine is those three and nothing else:
#
#   /etc/pam.d/nginx-helpertest-quick
#   /etc/pam.d/nginx-helpertest-slow
#   /etc/pam.d/nginx-helpertest-hang
#
# A service file already present and not written by this script stops the
# run instead of being overwritten.  The checks on processes and
# descriptors read /proc and need procps, which is to say Linux.

set -eu

NGINX=${1:?path to the nginx binary missing}
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CI_WORK:-$SRC/ci-work}/helper
PORT=${HELPER_PORT:-18600}
SLACK=${HELPER_SLACK:-3}

PREFIX=nginx-helpertest
MARK="# written by nginx-auth-pam-module ci/helper.sh for one run, removed after it"
HANG=30

[ "$(id -u)" = 0 ] || {
	echo "ci/helper.sh: has to run as root, to write /etc/pam.d/$PREFIX-*" >&2
	exit 2
}
for t in curl pgrep ps; do
	command -v "$t" > /dev/null 2>&1 || { echo "ci/helper.sh: $t is needed" >&2; exit 2; }
done
[ -d /proc/self/fd ] || { echo "ci/helper.sh: needs /proc" >&2; exit 2; }

is_ours() { [ "$(head -1 "/etc/pam.d/$PREFIX-$1" 2>/dev/null)" = "$MARK" ]; }

for s in quick slow hang; do
	if [ -e "/etc/pam.d/$PREFIX-$s" ] && ! is_ours "$s"; then
		echo "ci/helper.sh: /etc/pam.d/$PREFIX-$s exists and this script did not write it" >&2
		exit 1
	fi
done

ngx_started=
cleanup() {
	if [ -n "$ngx_started" ] && [ -f "$WORK/logs/nginx.pid" ]; then
		kill -QUIT "$(cat "$WORK/logs/nginx.pid")" 2>/dev/null || true
		_n=0
		while [ -f "$WORK/logs/nginx.pid" ] && [ "$_n" -lt 600 ]; do
			sleep 0.05
			_n=$((_n + 1))
		done
	fi
	# a sleep the stack started and that a failed run left behind, by its
	# pid and only while that pid is still such a sleep
	if [ -s "$WORK/hangs" ]; then
		while read -r _p; do
			if [ "$(ps -o args= -p "$_p" 2>/dev/null)" = "sleep $HANG" ]; then
				kill -KILL "$_p" 2>/dev/null || true
			fi
		done < "$WORK/hangs"
	fi
	for s in quick slow hang; do
		if is_ours "$s"; then
			rm -f "/etc/pam.d/$PREFIX-$s"
		fi
	done
}
trap cleanup EXIT INT TERM

rm -rf "$WORK"
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/out" "$WORK/tmp" \
	"$WORK/html/quick" "$WORK/html/slow" "$WORK/html/hang"
for d in quick slow hang; do
	echo 'let in' > "$WORK/html/$d/index.html"
done

# ------------------------------------------------------ the three services

# pam_exec runs what it is given without the caller's environment, so the
# paths are written into the scripts themselves.
cat > "$WORK/quick.sh" <<EOF
#!/bin/sh
echo quick >> "$WORK/entered"
EOF
cat > "$WORK/slow.sh" <<EOF
#!/bin/sh
echo slow >> "$WORK/entered"
exec sleep 2
EOF
cat > "$WORK/hang.sh" <<EOF
#!/bin/sh
echo \$\$ >> "$WORK/hangs"
exec sleep $HANG
EOF
chmod 755 "$WORK/quick.sh" "$WORK/slow.sh" "$WORK/hang.sh"

for s in quick slow hang; do
	cat > "/etc/pam.d/$PREFIX-$s" <<EOF
$MARK
auth     required  pam_exec.so quiet $WORK/$s.sh
auth     required  pam_permit.so
account  required  pam_permit.so
EOF
done

# ----------------------------------------------------------------- nginx

ngx_load=
if [ -n "${PAM_LOAD_MODULE:-}" ]; then
	ngx_load="load_module $PAM_LOAD_MODULE;"
fi

# The debug log is what the queue case waits on: it is the one place that
# says a login has been put in the queue.
cat > "$WORK/conf/nginx.conf" <<EOF
$ngx_load
user root $(id -gn);
daemon on;
master_process on;
worker_processes 1;
pid $WORK/logs/nginx.pid;
error_log $WORK/logs/error.log info;
error_log $WORK/logs/debug.log debug;
events { worker_connections 64; }
http {
    access_log off;
    auth_pam_helper on;
    auth_pam_queue 1;
    client_body_temp_path $WORK/tmp/cb;
    proxy_temp_path $WORK/tmp/px;
    fastcgi_temp_path $WORK/tmp/fc;
    uwsgi_temp_path $WORK/tmp/uw;
    scgi_temp_path $WORK/tmp/sc;

    server {
        listen 127.0.0.1:$PORT;
        root $WORK/html;

        location /quick/ {
            auth_pam              "quick";
            auth_pam_service_name "$PREFIX-quick";
        }

        location /slow/ {
            auth_pam              "slow";
            auth_pam_service_name "$PREFIX-slow";
            auth_pam_timeout      20s;
        }

        location /hang/ {
            auth_pam              "hang";
            auth_pam_service_name "$PREFIX-hang";
            auth_pam_timeout      2s;
        }

        location = /alive {
            return 200 'alive';
        }
    }
}
EOF

"$NGINX" -t -c "$WORK/conf/nginx.conf" -p "$WORK" > "$WORK/out/t.log" 2>&1 ||
	{ cat "$WORK/out/t.log"; exit 1; }

start_nginx() {
	# the wrapper is meant to be split into a command and its options
	# shellcheck disable=SC2086
	${PAM_WRAPPER:-} "$NGINX" -c "$WORK/conf/nginx.conf" -p "$WORK"
	ngx_started=1
}

# wait_for <seconds> <command...>: poll until the command succeeds
wait_for() {
	_limit=$1
	shift
	_w=0
	while ! "$@"; do
		_w=$((_w + 1))
		if [ "$_w" -gt $((_limit * 20)) ]; then
			return 1
		fi
		sleep 0.05
	done
}

fail=0
note() {
	echo "  $1" >&2
	fail=1
}

alive_answers() {
	[ "$(curl -s --max-time 2 "http://127.0.0.1:$PORT/alive" 2>/dev/null)" = alive ]
}

ms() { awk -v s="$1" 'BEGIN { printf "%d", s * 1000 + 0.5 }'; }

# A password made up for this run, to look for in the logs at the end.
# pam_permit does not read it, the module sends it all the same.
SECRET=$(od -An -tx1 -N12 /dev/urandom | tr -d ' \n')

# login <name> <location> <user> [curl options]: in the background, code
# and time written to out/<name>.res
login() {
	_name=$1 _loc=$2 _user=$3
	shift 3
	curl -s -o "$WORK/out/$_name.body" -w '%{http_code} %{time_total}\n' \
		--max-time 60 "$@" -u "$_user:$SECRET" \
		"http://127.0.0.1:$PORT/$_loc/index.html" > "$WORK/out/$_name.res" \
		2>/dev/null &
}

# result <name>: "code ms" once the login is through
result() {
	_r=$(cat "$WORK/out/$1.res" 2>/dev/null || true)
	echo "${_r%% *} $(ms "${_r#* }")"
}

# the helper the error log named last, and how many it has named
helpers() { grep -c 'PAM helper [0-9]* started' "$WORK/logs/error.log" || true; }
helper() {
	grep -o 'PAM helper [0-9]* started' "$WORK/logs/error.log" | tail -1 | cut -d' ' -f3
}
new_helper_since() { [ "$(helpers)" -gt "$1" ]; }

master() { cat "$WORK/logs/nginx.pid" 2>/dev/null; }
# the worker the master started last, by the master's own word: under a
# wrapper the command line is the wrapper's and says nothing
worker() {
	grep -o 'start worker process [0-9]*' "$WORK/logs/error.log" | tail -1 | cut -d' ' -f4
}

group_gone() { ! pgrep -g "$1" > /dev/null 2>&1; }
pid_gone() { ! kill -0 "$1" 2>/dev/null; }
hangs() {
	if [ -s "$WORK/hangs" ]; then
		grep -c . "$WORK/hangs"
	else
		echo 0
	fi
}
hang_since() { [ "$(hangs)" -gt "$1" ]; }
last_hang() { tail -1 "$WORK/hangs"; }
logged() { grep -qF "$1" "$WORK/logs/error.log"; }

# left <group> <sleep>: what of the two is still there, for the message
left() {
	echo "group $1: [$(pgrep -g "$1" | tr '\n' ' ')], sleep $2: $(pid_gone "$2" && echo gone || echo alive)"
}

# quick <name>: a login through the quick stack has to get in
quick() {
	login "$1" quick "$1"
	wait $!
	set -- "$1" "$(result "$1")"
	if [ "${2%% *}" = 200 ] && [ "$(cat "$WORK/out/$1.body")" = 'let in' ]; then
		echo "  the next login: 200 after ${2#* } ms"
	else
		note "the next login answered \"$2\", expected 200"
	fi
}

# hang_case <name> <user>: a login through the hanging stack, the sleep it
# started is the helper's child, and it is refused with 503 after the two
# seconds of its deadline
hang_case() {
	_before=$(hangs)
	_h=$(helper)
	login "$1" hang "$2"
	_lp=$!
	if ! wait_for $((SLACK + 10)) hang_since "$_before"; then
		note "$1: the login never entered the hanging stack"
		wait "$_lp" || true
		return
	fi
	_sleep=$(last_hang)
	_pp=$(ps -o ppid= -p "$_sleep" | tr -d ' ')
	_pg=$(ps -o pgid= -p "$_sleep" | tr -d ' ')
	if [ "$_pp" = "$_h" ]; then
		echo "  the stack's sleep $_sleep is a child of helper $_h, in process group $_pg"
	else
		note "$1: the stack's sleep $_sleep has parent \"$_pp\", not helper $_h"
	fi
	wait "$_lp" || true
	set -- "$1" "$(result "$1")"
	_t=${2#* }
	if [ "${2%% *}" = 503 ] && [ "$_t" -ge 1500 ] && [ "$_t" -le $((2000 + SLACK * 1000)) ]; then
		echo "  503 after $_t ms"
	else
		note "$1: answered \"$2\", expected 503 after about 2000 ms"
	fi
}

start_nginx
wait_for $((SLACK + 30)) alive_answers || {
	echo "ci/helper.sh: nginx does not answer on port $PORT" >&2
	cat "$WORK/logs/error.log" >&2
	exit 1
}
wait_for $((SLACK + 10)) new_helper_since 0 || {
	echo "ci/helper.sh: no helper said it started" >&2
	cat "$WORK/logs/error.log" >&2
	exit 1
}

# ----------------------------------------------------------------- cases

echo "--- what the helper holds ---"
H=$(helper)
W=$(worker)
# the three numbers are meant to be split
# shellcheck disable=SC2046
set -- $(ps -o ppid=,pgid=,sid= -p "$H")
echo "  helper $H, worker $W; the helper's parent $1, group $2, session $3"
[ "$1" != "$W" ] || note "the helper is the worker's child"
[ "$2" = "$H" ] || note "the helper does not lead a process group of its own"
[ "$3" = "$H" ] || note "the helper does not lead a session of its own"
# Under a wrapper the process is valgrind's: the command line is its own,
# and so are the descriptors it keeps at the top of the range, which the
# program it runs cannot see.  Those two are left out there and said so.
title=$(ps -o args= -p "$H")
case $title in
*"PAM helper"*) echo "  its title: $title" ;;
*)
	if [ -n "${PAM_WRAPPER:-}" ]; then
		echo "  its title: not checked under PAM_WRAPPER"
	else
		note "the helper's title is \"$title\""
	fi
	;;
esac

if [ -n "${PAM_WRAPPER:-}" ]; then
	fds=$(ls /proc/"$H"/fd | sort -n | awk '$1 < 1000' | tr '\n' ' ')
else
	fds=$(ls /proc/"$H"/fd | sort -n | tr '\n' ' ')
fi
if [ "$fds" = "0 1 2 3 " ]; then
	echo "  descriptors: $fds"
else
	note "the helper holds descriptors $fds, expected 0 1 2 3"
fi
for fd in 0 1; do
	[ "$(readlink "/proc/$H/fd/$fd")" = /dev/null ] ||
		note "descriptor $fd is $(readlink "/proc/$H/fd/$fd"), not /dev/null"
done
[ "$(readlink "/proc/$H/fd/2")" = "$(readlink "/proc/$W/fd/2")" ] ||
	note "descriptor 2 is $(readlink "/proc/$H/fd/2"), the worker's is $(readlink "/proc/$W/fd/2")"
case $(readlink "/proc/$H/fd/3") in
socket:*) ;;
*) note "descriptor 3 is $(readlink "/proc/$H/fd/3"), not a socket" ;;
esac

# The listening socket by its inode: /proc/net/tcp has the local address
# in hex and state 0A for LISTEN.
hexport=$(printf '%04X' "$PORT")
inode=$(awk -v a="0100007F:$hexport" '$2 == a && $4 == "0A" { print $10 }' /proc/net/tcp | head -1)
if [ -z "$inode" ]; then
	note "the listening socket on port $PORT is not in /proc/net/tcp"
else
	held_by() {
		for _f in /proc/"$1"/fd/*; do
			[ "$(readlink "$_f")" = "socket:[$inode]" ] && return 0
		done
		return 1
	}
	if held_by "$W"; then
		if held_by "$H"; then
			note "the helper holds the listening socket"
		else
			echo "  the listening socket, inode $inode: the worker holds it, the helper does not"
		fi
	else
		note "the worker does not hold the listening socket either, the check proves nothing"
	fi
fi

echo "--- a stack that hangs, auth_pam_timeout 2s ---"
H1=$(helper)
n=$(helpers)
hang_case hang1 hanger
S1=$(last_hang)
if wait_for $((SLACK + 5)) group_gone "$H1" && wait_for 1 pid_gone "$S1"; then
	echo "  helper $H1 and the sleep $S1 are gone"
else
	note "after the deadline, still there: $(left "$H1" "$S1")"
fi
if wait_for $((SLACK + 5)) new_helper_since "$n"; then
	echo "  helper $(helper) started in its place"
else
	note "no new helper after the deadline"
fi
logged "no answer from the PAM helper within 2000 ms" ||
	note "the log does not say the login ran out of time"
logged "PAM helper $H1 killed" || note "the log does not say helper $H1 was killed"
quick next1

echo "--- a second failure in a row waits before the next start ---"
# next1 got in, so the count is back at zero: the first of these two is a
# failure on its own and is replaced at once, the second is the second in
# a row and waits a second
n=$(helpers)
hang_case hang2 hanger
wait_for $((SLACK + 5)) new_helper_since "$n" || note "no new helper after the first failure"
hang_case hang3 hanger
if logged "failed 2 times in a row, next start in 1000 ms"; then
	echo "  the log: $(grep -o 'failed 2 times in a row.*' "$WORK/logs/error.log" | tail -1)"
else
	note "the log does not say the next start was put off"
fi
quick next2

echo "--- more logins than the queue takes, auth_pam_queue 1 ---"
: > "$WORK/entered"
login qa slow qa
pa=$!
wait_for $((SLACK + 10)) grep -q slow "$WORK/entered" ||
	note "the first login never entered the slow stack"
login qb slow qb
pb=$!
wait_for $((SLACK + 10)) grep -q "for user 'qb' queued, 1 waiting" "$WORK/logs/debug.log" ||
	note "the second login was never queued"
for q in qc qd; do
	login "$q" slow "$q"
	wait $!
	r=$(result "$q")
	if [ "${r%% *}" = 503 ] && [ ! -s "$WORK/out/qa.res" ]; then
		echo "  $q: 503 after ${r#* } ms, while the first is still inside the stack"
	else
		note "$q answered \"$r\", expected 503 before the first login was through"
	fi
done
a=$(curl -s --max-time 10 "http://127.0.0.1:$PORT/alive" || true)
if [ "$a" = alive ] && [ ! -s "$WORK/out/qa.res" ]; then
	echo "  /alive answered while the first is still inside the stack"
else
	note "/alive did not answer before the first login was through"
fi
wait "$pa" || true
wait "$pb" || true
for q in qa qb; do
	r=$(result "$q")
	if [ "${r%% *}" = 200 ]; then
		echo "  $q: 200 after ${r#* } ms"
	else
		note "$q answered \"$r\", expected 200"
	fi
done
logged "requests are waiting for the PAM helper already" ||
	note "the log does not say why the two were refused"

echo "--- the client hangs up while the helper works on it ---"
H2=$(helper)
n=$(helpers)
before=$(hangs)
login gone hang gone --max-time 0.5
lp=$!
wait_for $((SLACK + 10)) hang_since "$before" || note "the login never entered the stack"
S2=$(last_hang)
wait "$lp" || true
[ "$(cat "$WORK/out/gone.res" | cut -c1-3)" = 000 ] || note "the client did not hang up"
if wait_for $((2 + SLACK + 5)) group_gone "$H2" && wait_for 1 pid_gone "$S2"; then
	echo "  helper $H2 and the sleep $S2 are gone"
else
	note "after the client hung up, still there: $(left "$H2" "$S2")"
fi
wait_for $((SLACK + 5)) new_helper_since "$n" || note "no new helper after that"
quick next3

echo "--- a helper killed from outside ---"
H3=$(helper)
n=$(helpers)
kill -KILL "$H3"
if wait_for $((SLACK + 5)) new_helper_since "$n"; then
	echo "  helper $H3 killed, $(helper) started in its place"
else
	note "no new helper after $H3 was killed"
fi
logged "PAM helper $H3 ended unexpectedly" || note "the log does not say $H3 went away"
quick next4

echo "--- a reload in the middle of a hanging login ---"
W1=$(worker)
H4=$(helper)
n=$(helpers)
before=$(hangs)
login reload hang reloader
lp=$!
wait_for $((SLACK + 10)) hang_since "$before" || note "the login never entered the stack"
S4=$(last_hang)
"$NGINX" -c "$WORK/conf/nginx.conf" -p "$WORK" -s reload
wait "$lp" || true
r=$(result reload)
[ "${r%% *}" = 503 ] && echo "  the login: 503 after ${r#* } ms" ||
	note "the login during the reload answered \"$r\", expected 503"
if wait_for $((SLACK + 10)) pid_gone "$W1" && wait_for $((SLACK + 5)) group_gone "$H4" &&
	wait_for 1 pid_gone "$S4"
then
	echo "  the old worker $W1, its helper $H4 and the sleep $S4 are gone"
else
	note "after the reload, still there: worker $W1: $(pid_gone "$W1" && echo gone || echo alive), $(left "$H4" "$S4")"
fi
wait_for $((SLACK + 10)) new_helper_since "$n" || note "no helper after the reload"
W2=$(worker)
H5=$(helper)
if grep -q "$W2#.*PAM helper $H5 started" "$WORK/logs/error.log"; then
	echo "  the new worker $W2 has helper $H5"
else
	note "helper $H5 is not the new worker's"
fi
quick next5

echo "--- the worker killed from outside, its helper idle ---"
n=$(helpers)
kill -KILL "$W2"
if wait_for $((SLACK + 5)) group_gone "$H5"; then
	echo "  worker $W2 killed, its helper $H5 left on its own"
else
	note "helper $H5 is still there after its worker $W2 was killed"
fi
wait_for $((SLACK + 10)) new_helper_since "$n" || note "the new worker has no helper"
wait_for $((SLACK + 10)) alive_answers || note "nginx does not answer after the worker was killed"
quick next6

echo "--- a stop in the middle of a hanging login ---"
M=$(master)
W3=$(worker)
H6=$(helper)
before=$(hangs)
login stop hang stopper
lp=$!
wait_for $((SLACK + 10)) hang_since "$before" || note "the login never entered the stack"
S6=$(last_hang)
"$NGINX" -c "$WORK/conf/nginx.conf" -p "$WORK" -s stop
wait "$lp" || true
if wait_for $((SLACK + 10)) pid_gone "$M" && wait_for $((SLACK + 5)) group_gone "$H6" &&
	wait_for 1 pid_gone "$S6"
then
	echo "  nginx $M, worker $W3, helper $H6 and the sleep $S6 are gone"
else
	note "after the stop, still there: master $M: $(pid_gone "$M" && echo gone || echo alive), $(left "$H6" "$S6")"
fi

echo "--- the logs ---"
if grep -rlF "$SECRET" "$WORK/logs" > "$WORK/out/leak" 2>/dev/null; then
	note "the password is in $(tr '\n' ' ' < "$WORK/out/leak")"
else
	echo "  the password is in none of them, debug level included"
fi
# the one signal this run sent a worker itself
if grep -E '\[alert\]|\[emerg\]|\[crit\]|exited on signal' "$WORK/logs/error.log" |
	grep -v "worker process $W2 exited on signal 9"
then
	note "the log carries the lines above"
else
	echo "  no alert, emerg or crit, and no process that died, but the worker killed on purpose"
fi
echo "  $(helpers) helpers started in all"

if [ "$fail" -ne 0 ]; then
	echo >&2
	echo "--- the error log, last 60 lines ---" >&2
	tail -60 "$WORK/logs/error.log" >&2 2>/dev/null || true
fi

exit $fail
