#!/bin/sh
#
# Measure what a slow PAM stack does to everything else a worker serves.
#
# usage: ci/blocking.sh <nginx binary>
#
#     BLOCKING_EXPECT  blocks (the default) or does-not-block
#     BLOCKING_HELPER  off (the default) or on, for auth_pam_helper
#     BLOCKING_DELAY   seconds the slow stack takes, 2 by default
#     BLOCKING_RUNS    how often each measurement is taken, 5
#     BLOCKING_PORT    nginx, 18590 by default
#
# Set PAM_LOAD_MODULE to the path of ngx_http_auth_pam_module.so to test a
# loadable build.
#
# One worker, and three locations: /slow/ asks a PAM service whose first
# module runs a program that sleeps, /unix/ asks plain pam_unix, and
# /alive answers with a return and asks nobody anything.  A login is
# started, the test waits until the PAM stack has been entered, and only
# then asks /alive.  The time /alive takes is the number this is about.
# A fourth, /hop/, only passes a request on from one service to the other.
#
# pam_authenticate() does not return before every module of the stack
# has.  Run in the worker, as it is with auth_pam_helper off, /alive waits
# until the login is through.  That is what BLOCKING_EXPECT=blocks says,
# and the run fails if /alive comes back quickly: the measurement then no
# longer describes the module, and whoever changed that has to change the
# expectation with it.  With the helper on, PAM runs in a process of its
# own and the workflow expects does-not-block; the same run then fails on
# a worker that stalls again.
#
# The verdict per run is drawn at half the delay.  /alive takes a few
# milliseconds when nothing is in its way and most of a whole delay when
# something is, so a slow machine does not move one outcome into the
# other.
#
# pam_unix waits about two seconds after a failed attempt unless it is
# told nodelay, and that wait is spent in the same call.  So a stock stack
# and nothing more than a mistyped password is enough to hold a worker
# that runs PAM itself.  With BLOCKING_EXPECT=blocks the /unix/ case only
# measures, the delay is random and part of it may fall before /alive is
# asked; with does-not-block it carries a verdict like the slow stack.
#
# Has to run as root, to write the two service files.  What it changes on
# the machine is those two and nothing else:
#
#   /etc/pam.d/nginx-slowtest       pam_exec, then pam_permit
#   /etc/pam.d/nginx-slowtest-unix  pam_exec, then pam_unix
#
# pam_exec runs a script in this run's work directory that marks the
# moment the stack is entered, one line each time, so that the number of
# PAM transactions one request costs can be counted as well.  No user is
# needed: pam_permit lets anybody in, and the pam_unix case is asked for a
# user that does not exist.  A
# service file already present and not written by this script stops the
# run instead of being overwritten.

set -eu

NGINX=${1:?path to the nginx binary missing}
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CI_WORK:-$SRC/ci-work}/blocking
PORT=${BLOCKING_PORT:-18590}
DELAY=${BLOCKING_DELAY:-2}
RUNS=${BLOCKING_RUNS:-5}
EXPECT=${BLOCKING_EXPECT:-blocks}
HELPER=${BLOCKING_HELPER:-off}

SLOW=nginx-slowtest
UNIX=nginx-slowtest-unix
MARK="# written by nginx-auth-pam-module ci/blocking.sh for one run, removed after it"

case $EXPECT in
blocks|does-not-block) ;;
*)
	echo "ci/blocking.sh: BLOCKING_EXPECT is blocks or does-not-block," >&2
	echo "ci/blocking.sh: not \"$EXPECT\"" >&2
	exit 2
	;;
esac

case $HELPER in
on|off) ;;
*)
	echo "ci/blocking.sh: BLOCKING_HELPER is on or off, not \"$HELPER\"" >&2
	exit 2
	;;
esac

[ "$(id -u)" = 0 ] || {
	echo "ci/blocking.sh: has to run as root, to write /etc/pam.d/$SLOW" >&2
	exit 2
}
command -v curl > /dev/null || { echo "curl(1) is needed" >&2; exit 2; }

is_ours() { [ "$(head -1 "/etc/pam.d/$1" 2>/dev/null)" = "$MARK" ]; }

for s in $SLOW $UNIX; do
	if [ -e "/etc/pam.d/$s" ] && ! is_ours "$s"; then
		echo "ci/blocking.sh: /etc/pam.d/$s exists and this script did not write it" >&2
		exit 1
	fi
done

ngx_started=
cleanup() {
	if [ -n "$ngx_started" ] && [ -f "$WORK/logs/nginx.pid" ]; then
		kill -QUIT "$(cat "$WORK/logs/nginx.pid")" 2>/dev/null || true
		# until nginx is gone, so that nothing of this run outlives it
		# and a wrapper has written its report before anybody reads it
		_n=0
		while [ -f "$WORK/logs/nginx.pid" ] && [ "$_n" -lt 600 ]; do
			sleep 0.05
			_n=$((_n + 1))
		done
	fi
	for s in $SLOW $UNIX; do
		if is_ours "$s"; then
			rm -f "/etc/pam.d/$s"
		fi
	done
}
trap cleanup EXIT INT TERM

rm -rf "$WORK"
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/out" "$WORK/tmp" \
	"$WORK/html/slow" "$WORK/html/unix"
echo 'let in' > "$WORK/html/slow/index.html"
echo 'let in' > "$WORK/html/unix/index.html"

# ------------------------------------------------------ the two services

ENTERED=$WORK/entered

# pam_exec waits for what it runs, and runs it without the caller's
# environment, so the paths are written into the scripts themselves.
cat > "$WORK/slow-stack.sh" <<EOF
#!/bin/sh
echo entered >> "$ENTERED"
exec sleep $DELAY
EOF
cat > "$WORK/enter-stack.sh" <<EOF
#!/bin/sh
echo entered >> "$ENTERED"
EOF
chmod 755 "$WORK/slow-stack.sh" "$WORK/enter-stack.sh"

cat > "/etc/pam.d/$SLOW" <<EOF
$MARK
auth     required  pam_exec.so quiet $WORK/slow-stack.sh
auth     required  pam_permit.so
account  required  pam_permit.so
EOF

# pam_unix without nodelay, as a stock stack has it
cat > "/etc/pam.d/$UNIX" <<EOF
$MARK
auth     optional  pam_exec.so quiet $WORK/enter-stack.sh
auth     required  pam_unix.so
account  required  pam_unix.so
EOF

# ----------------------------------------------------------------- nginx

ngx_load=
if [ -n "${PAM_LOAD_MODULE:-}" ]; then
	ngx_load="load_module $PAM_LOAD_MODULE;"
fi

cat > "$WORK/conf/nginx.conf" <<EOF
$ngx_load
user root $(id -gn);
daemon on;
master_process on;
worker_processes 1;
pid $WORK/logs/nginx.pid;
error_log $WORK/logs/error.log info;
events { worker_connections 64; }
http {
    access_log off;
    auth_pam_helper $HELPER;
    client_body_temp_path $WORK/tmp/cb;
    proxy_temp_path $WORK/tmp/px;
    fastcgi_temp_path $WORK/tmp/fc;
    uwsgi_temp_path $WORK/tmp/uw;
    scgi_temp_path $WORK/tmp/sc;

    server {
        listen 127.0.0.1:$PORT;
        root $WORK/html;

        location /slow/ {
            auth_pam              "slow";
            auth_pam_service_name "$SLOW";
        }

        location /unix/ {
            auth_pam              "unix";
            auth_pam_service_name "$UNIX";
        }

        location /hop/ {
            auth_pam              "hop";
            auth_pam_service_name "$SLOW";
            try_files             /nothing-here /unix/index.html;
        }

        location = /alive {
            return 200 'alive';
        }
    }
}
EOF

"$NGINX" -t -c "$WORK/conf/nginx.conf" -p "$WORK" > "$WORK/out/t.log" 2>&1 ||
	{ cat "$WORK/out/t.log"; exit 1; }
"$NGINX" -c "$WORK/conf/nginx.conf" -p "$WORK"
ngx_started=1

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

alive_answers() {
	[ "$(curl -s --max-time 2 "http://127.0.0.1:$PORT/alive" 2>/dev/null)" = alive ]
}
wait_for 10 alive_answers || {
	echo "ci/blocking.sh: nginx does not answer on port $PORT" >&2
	cat "$WORK/logs/error.log" >&2
	exit 1
}

ms() { awk -v s="$1" 'BEGIN { printf "%d", s * 1000 + 0.5 }'; }
half=$(awk -v d="$DELAY" 'BEGIN { printf "%d", d * 500 }')

# One curl for /alive, its time in milliseconds on stdout.  The ceiling is
# generous: a worker that never comes back is a finding too, and it must
# come out as a number and not as a hung job.
alive_ms() {
	out=$(curl -s -o "$WORK/out/alive.body" -w '%{http_code} %{time_total}' \
		--max-time $((DELAY * 10 + 10)) "http://127.0.0.1:$PORT/alive" ||
		true)
	if [ "${out%% *}" != 200 ] ||
		[ "$(cat "$WORK/out/alive.body" 2>/dev/null)" != alive ]
	then
		echo "ci/blocking.sh: /alive answered \"$out\"" >&2
		echo 999999
		return
	fi
	ms "${out#* }"
}

# start_login <name> <location> <user>: a login in the background, code
# and time written to out/<name>.res.  The file is asked for by its name,
# so that each login is one PAM transaction and nothing else; the request
# for the directory has a case of its own below.
start_login() {
	curl -s -o "$WORK/out/$1.body" -w '%{http_code} %{time_total}\n' \
		--max-time $((DELAY * 20 + 20)) -u "$3:secret" \
		"http://127.0.0.1:$PORT/$2/index.html" > "$WORK/out/$1.res" \
		2>/dev/null &
}

entered() { [ -s "$ENTERED" ]; }

fail=0
note() {
	echo "  $1" >&2
	fail=1
}

summary=$WORK/summary.md
{
	echo "### PAM: one worker, a PAM stack that takes ${DELAY} s, auth_pam_helper $HELPER"
	echo
	echo "Expected: $EXPECT"
	echo
	echo "| measurement | ms |"
	echo "|---|---|"
} > "$summary"

row() { echo "| $1 | $2 |" >> "$summary"; }

# ---------------------------------------------------------------- the runs

echo "--- /alive with nothing else to do ---"
i=1
while [ "$i" -le "$RUNS" ]; do
	t=$(alive_ms)
	echo "  run $i: $t ms"
	row "idle /alive, run $i" "$t"
	i=$((i + 1))
done

echo "--- /alive while a login is inside the slow stack ---"
blocked=0
free=0
i=1
while [ "$i" -le "$RUNS" ]; do
	rm -f "$ENTERED"
	start_login "run$i" slow somebody
	login_pid=$!
	if ! wait_for $((DELAY * 5 + 10)) entered; then
		note "run $i: the login never entered the PAM stack"
		wait "$login_pid" || true
		i=$((i + 1))
		continue
	fi
	t=$(alive_ms)
	wait "$login_pid" || true
	res=$(cat "$WORK/out/run$i.res" 2>/dev/null || true)
	if [ "${res%% *}" != 200 ] || [ "$(cat "$WORK/out/run$i.body")" != 'let in' ]
	then
		note "run $i: the slow login itself answered \"$res\""
	fi
	slow=$(ms "${res#* }")
	if [ "$t" -gt "$half" ]; then
		verdict=blocked
		blocked=$((blocked + 1))
	else
		verdict=free
		free=$((free + 1))
	fi
	echo "  run $i: /alive $t ms, the login $slow ms, $verdict"
	row "/alive during a slow login, run $i ($verdict)" "$t"
	row "that slow login, run $i" "$slow"
	i=$((i + 1))
done

echo "--- two slow logins at once ---"
start_login par1 slow somebody
p1=$!
start_login par2 slow somebody
p2=$!
wait "$p1" || true
wait "$p2" || true
r1=$(cat "$WORK/out/par1.res" 2>/dev/null || true)
r2=$(cat "$WORK/out/par2.res" 2>/dev/null || true)
if [ "${r1%% *}" = 200 ] && [ "${r2%% *}" = 200 ]; then
	a=$(ms "${r1#* }")
	b=$(ms "${r2#* }")
	echo "  $a ms and $b ms"
	row "two at once, the first" "$a"
	row "two at once, the second" "$b"
else
	note "two at once answered \"$r1\" and \"$r2\""
fi

echo "--- /alive after the client of a slow login has hung up ---"
rm -f "$ENTERED"
curl -s -o /dev/null --max-time "$(awk -v d="$DELAY" 'BEGIN { print d / 4 }')" \
	-u somebody:secret "http://127.0.0.1:$PORT/slow/index.html" 2>/dev/null &
gone_pid=$!
if wait_for $((DELAY * 5 + 10)) entered; then
	wait "$gone_pid" || true
	t=$(alive_ms)
	echo "  $t ms after the client was gone"
	row "/alive after the client hung up" "$t"
else
	wait "$gone_pid" || true
	note "the abandoned login never entered the PAM stack"
fi

echo "--- PAM transactions for a request that ends in an index file ---"
# The access phase runs again after the internal redirect the index module
# makes from /slow/ to /slow/index.html, and nginx clears a module's
# request context on every redirect.  The module keeps a successful check
# where the redirect does not clear it, so the stack is entered once.  It
# used to be entered twice, and the request took twice the delay.
rm -f "$ENTERED"
out=$(curl -s -o "$WORK/out/dir.body" -w '%{http_code} %{time_total}' \
	--max-time $((DELAY * 20 + 20)) -u somebody:secret \
	"http://127.0.0.1:$PORT/slow/" || true)
n=$(grep -c . "$ENTERED" 2>/dev/null || true)
echo "  ${out%% *} after $(ms "${out#* }") ms, the stack entered ${n:-0} times"
row "request for the directory, PAM entered ${n:-0} times" "$(ms "${out#* }")"
if [ "${out%% *}" != 200 ] || [ "$(cat "$WORK/out/dir.body")" != 'let in' ]; then
	note "the request for the directory answered \"$out\""
fi
if [ "${n:-0}" != 1 ]; then
	note "a request for the directory entered the PAM stack ${n:-0} times, not once"
fi

echo "--- a redirect into another service is asked again ---"
# What is kept holds for the same service and the same credentials only.
# /hop/ lets anybody in through the slow stack and then sends the request
# on, by try_files, into /unix/, whose pam_unix knows nobody called
# somebody.  Carrying the first answer over would let the request in.
rm -f "$ENTERED"
out=$(curl -s -o "$WORK/out/hop.body" -w '%{http_code}' \
	--max-time $((DELAY * 20 + 20)) -u somebody:secret \
	"http://127.0.0.1:$PORT/hop/x" || true)
n=$(grep -c . "$ENTERED" 2>/dev/null || true)
echo "  $out, the stacks entered ${n:-0} times"
if [ "$out" != 401 ] || grep -q 'let in' "$WORK/out/hop.body"; then
	note "a redirect from one service into another answered $out, not 401"
fi
if [ "${n:-0}" != 2 ]; then
	note "the two services were entered ${n:-0} times together, not twice"
fi

echo "--- /alive while pam_unix waits after a wrong password ---"
unix_blocked=0
i=1
while [ "$i" -le "$RUNS" ]; do
	rm -f "$ENTERED"
	start_login "unix$i" unix ngx-no-such-user
	login_pid=$!
	if ! wait_for $((DELAY * 5 + 10)) entered; then
		note "unix run $i: the login never entered the PAM stack"
		wait "$login_pid" || true
		i=$((i + 1))
		continue
	fi
	t=$(alive_ms)
	wait "$login_pid" || true
	res=$(cat "$WORK/out/unix$i.res" 2>/dev/null || true)
	if [ "${res%% *}" != 401 ]; then
		note "unix run $i: the refused login answered \"$res\""
	fi
	echo "  run $i: /alive $t ms, the refusal $(ms "${res#* }") ms"
	row "/alive during a refused pam_unix login, run $i" "$t"
	if [ "$t" -gt "$half" ]; then
		unix_blocked=$((unix_blocked + 1))
	fi
	i=$((i + 1))
done

# ---------------------------------------------------------------- verdict

echo "--- verdict, at ${half} ms ---"
echo "  $blocked of $RUNS runs blocked, $free did not, expected: $EXPECT"
{
	echo
	echo "$blocked of $RUNS slow logins blocked /alive beyond ${half} ms."
} >> "$summary"

case $EXPECT in
blocks)
	if [ "$blocked" -ne "$RUNS" ]; then
		note "expected every run to block, $free did not"
		note "if the module no longer blocks, set BLOCKING_EXPECT=does-not-block"
	fi
	;;
does-not-block)
	if [ "$free" -ne "$RUNS" ]; then
		note "expected no run to block, $blocked did"
	fi
	if [ "$unix_blocked" -ne 0 ]; then
		note "expected no refused pam_unix login to block, $unix_blocked did"
	fi
	;;
esac

if grep -E '\[alert\]|\[emerg\]|exited on signal' "$WORK/logs/error.log"; then
	note "the log carries an alert, an emerg or a worker that died"
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	cat "$summary" >> "$GITHUB_STEP_SUMMARY"
fi

if [ "$fail" -ne 0 ]; then
	echo >&2
	echo "--- the error log, last 40 lines ---" >&2
	tail -40 "$WORK/logs/error.log" >&2 2>/dev/null || true
fi

exit $fail
