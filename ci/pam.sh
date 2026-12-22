#!/bin/sh
#
# Log a real account in through a real PAM stack, and lock it out again.
#
# t/ says which configurations are accepted and that a request without
# credentials, or with credentials for a service that does not exist, is
# refused.  It cannot say that the right password lets somebody in, or
# that an account the system has locked or expired stays out: that needs a
# user and a PAM service, and both are things of the machine and not of
# the test.  This script makes both, uses them, and takes them away again.
#
# usage: ci/pam.sh <nginx binary>
#
#     PAM_PORT     port nginx listens on, 18580 by default
#     PAM_HELPER   off (the default) to ask PAM in the worker, on to ask it
#                  through the helper process, auth_pam_helper
#
# Set PAM_LOAD_MODULE to the path of ngx_http_auth_pam_module.so to test a
# loadable build, and PAM_WRAPPER to a command nginx is started under, such
# as valgrind with its options; it is split on blanks.
#
# It has to run as root, three times over: to create the user, to write
# the service file, and because pam_unix reads /etc/shadow, which only
# root may.  nginx therefore runs as root here as well, which is what a
# test may do and a server should not; the README says what a real setup
# needs instead.
#
# What it changes on the machine, and nothing else:
#
#   a user ngxpamtest, without a home directory and without a shell, its
#   password made up for this run, and the mail spool useradd may give it;
#   /etc/pam.d/nginx-pamtest, a service of its own that nothing else uses.
#
# Both are made by this script and removed by it on every way out.  Either
# one already present and not made by this script is a reason to stop,
# not something to overwrite.

set -eu

NGINX=${1:?path to the nginx binary missing}
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=${CI_WORK:-$SRC/ci-work}/pam
PORT=${PAM_PORT:-18580}
HELPER=${PAM_HELPER:-off}

case $HELPER in
on|off) ;;
*)
	echo "ci/pam.sh: PAM_HELPER is on or off, not \"$HELPER\"" >&2
	exit 2
	;;
esac

USER_NAME=ngxpamtest
USER_GECOS="nginx-auth-pam-module ci/pam.sh"
SERVICE=nginx-pamtest
SERVICE_FILE=/etc/pam.d/$SERVICE
MARK="# written by nginx-auth-pam-module ci/pam.sh for one run, removed after it"

[ "$(id -u)" = 0 ] || {
	echo "ci/pam.sh: has to run as root, see the comment at the top" >&2
	exit 2
}
command -v curl > /dev/null || { echo "curl(1) is needed" >&2; exit 2; }
for t in useradd userdel usermod chage chpasswd getent; do
	command -v "$t" > /dev/null 2>&1 || {
		echo "ci/pam.sh: $t is needed" >&2
		exit 2
	}
done

# ------------------------------------------------- what is ours to remove

# A user of that name is only ours if it carries the comment this script
# gives it; a service file only if it starts with the mark.  A run that was
# killed leaves both behind, and they are taken over; anything else is
# somebody else's and stops the run.
user_is_ours() {
	getent passwd "$USER_NAME" | cut -d: -f5 | grep -qxF "$USER_GECOS"
}
service_is_ours() {
	[ "$(head -1 "$SERVICE_FILE" 2>/dev/null)" = "$MARK" ]
}

if getent passwd "$USER_NAME" > /dev/null && ! user_is_ours; then
	echo "ci/pam.sh: a user $USER_NAME exists and this script did not make it" >&2
	exit 1
fi
if [ -e "$SERVICE_FILE" ] && ! service_is_ours; then
	echo "ci/pam.sh: $SERVICE_FILE exists and this script did not write it" >&2
	exit 1
fi

# userdel leaves the mail spool behind, which useradd creates on systems
# that ask it to (Rocky and RHEL do, Ubuntu does not).  It is removed only
# while it still belongs to the uid the user had.
remove_user() {
	uid=$(id -u "$USER_NAME")
	userdel "$USER_NAME"
	for spool in /var/spool/mail/$USER_NAME /var/mail/$USER_NAME; do
		if [ -f "$spool" ] && [ "$(stat -c %u "$spool")" = "$uid" ]; then
			rm -f "$spool"
		fi
	done
}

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
	if user_is_ours; then
		remove_user || true
	fi
	if service_is_ours; then
		rm -f "$SERVICE_FILE"
	fi
}
trap cleanup EXIT INT TERM

rm -rf "$WORK"
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/out" "$WORK/tmp" "$WORK/html/t"
echo 'behind the password' > "$WORK/html/t/index.html"

# ------------------------------------------------------- user and service

if user_is_ours; then
	remove_user
fi
useradd -M -s /usr/sbin/nologin -c "$USER_GECOS" "$USER_NAME"

# A password nobody knows outside this run, and nothing in it that the
# shell or a URL would read as anything else.
PASSWORD=$(od -An -tx1 -N12 /dev/urandom | tr -d ' \n')
echo "$USER_NAME:$PASSWORD" | chpasswd

# pam_unix and nothing else: what the system knows about the account is
# what decides.  nodelay because the cases below fail on purpose and
# pam_unix would otherwise wait two seconds after each of them;
# ci/blocking.sh measures that wait on its own.
cat > "$SERVICE_FILE" <<EOF
$MARK
auth     required  pam_unix.so nodelay
account  required  pam_unix.so
EOF

# ----------------------------------------------------------------- nginx

ngx_load=
if [ -n "${PAM_LOAD_MODULE:-}" ]; then
	ngx_load="load_module $PAM_LOAD_MODULE;"
fi

# Not a return in the protected location: that runs in the rewrite phase,
# before the access phase this module sits in.
#
# A second log at debug level, so that the check for the password at the
# end reads everything the module and nginx can write, not only what an
# info level lets through.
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
    auth_pam_helper $HELPER;
    client_body_temp_path $WORK/tmp/cb;
    proxy_temp_path $WORK/tmp/px;
    fastcgi_temp_path $WORK/tmp/fc;
    uwsgi_temp_path $WORK/tmp/uw;
    scgi_temp_path $WORK/tmp/sc;

    server {
        listen 127.0.0.1:$PORT;
        root $WORK/html;

        location /t/ {
            auth_pam              "pam test";
            auth_pam_service_name "$SERVICE";
        }

        location = /alive {
            return 200 'alive';
        }
    }
}
EOF

"$NGINX" -t -c "$WORK/conf/nginx.conf" -p "$WORK" > "$WORK/out/t.log" 2>&1 ||
	{ cat "$WORK/out/t.log"; exit 1; }
started=$(date +%s)
# the wrapper is meant to be split into a command and its options
# shellcheck disable=SC2086
${PAM_WRAPPER:-} "$NGINX" -c "$WORK/conf/nginx.conf" -p "$WORK"
ngx_started=1

i=0
until [ "$(curl -s --max-time 2 "http://127.0.0.1:$PORT/alive" 2>/dev/null)" = alive ]
do
	i=$((i + 1))
	# thirty seconds, which a start under valgrind needs
	if [ "$i" -gt 600 ]; then
		echo "ci/pam.sh: nginx does not answer on port $PORT" >&2
		cat "$WORK/logs/error.log" >&2
		exit 1
	fi
	sleep 0.05
done

fail=0
note() {
	echo "  $1" >&2
	fail=1
}

# ask <user> <password>: the status code, with the body in out/body
ask() {
	curl -s -o "$WORK/out/body" -D "$WORK/out/head" -w '%{http_code}' \
		--max-time 30 -u "$1:$2" "http://127.0.0.1:$PORT/t/" || true
}

# What the module logged for the last request: it says "not authenticated"
# when pam_authenticate refused and "invalid account" when pam_acct_mgmt
# did, and those two are what tells a wrong password from a locked door.
log_mark() { wc -l < "$WORK/logs/error.log" | tr -d ' '; }
logged_since() {
	tail -n +"$(($1 + 1))" "$WORK/logs/error.log" | grep -F "user '$USER_NAME' - $2"
}

let_in() {
	code=$(ask "$USER_NAME" "$PASSWORD")
	if [ "$code" = 200 ] && [ "$(cat "$WORK/out/body")" = 'behind the password' ]
	then
		echo "  200 and the file"
	else
		note "code $code with the right password"
		sed 's/^/  /' "$WORK/logs/error.log" | tail -5 >&2
	fi
}

# refused <password> <log text>: 401 with the realm, and the log line of
# the phase that refused
refused() {
	code=$(ask "$USER_NAME" "$1")
	realm=$(sed -n 's/^WWW-Authenticate: *Basic realm="\([^"]*\)".*/\1/p' \
		"$WORK/out/head" | tr -d '\r')
	if [ "$code" = 401 ] && [ "$realm" = "pam test" ] &&
		! grep -q 'behind the password' "$WORK/out/body" &&
		logged_since "$mark" "$2" > /dev/null
	then
		echo "  401, the realm, and the log says: $(logged_since "$mark" "$2" |
			sed -e 's/.*PAM: //' -e 's/, client: .*//' | head -1)"
	else
		note "code $code, realm \"$realm\", expected 401 and \"$2\" in the log"
		tail -n +"$((mark + 1))" "$WORK/logs/error.log" | sed 's/^/  /' >&2
	fi
}

# ------------------------------------------------------------- the cases

echo "--- the right password ---"
let_in

echo "--- a wrong password ---"
mark=$(log_mark)
refused "not-$PASSWORD" "not authenticated"

echo "--- somebody the system does not know ---"
mark=$(log_mark)
code=$(ask ngx-no-such-user "$PASSWORD")
if [ "$code" = 401 ] && ! grep -q 'behind the password' "$WORK/out/body"; then
	echo "  401"
else
	note "code $code for a user that does not exist"
fi

echo "--- a locked account, with the right password ---"
usermod -L "$USER_NAME"
mark=$(log_mark)
refused "$PASSWORD" "not authenticated"
usermod -U "$USER_NAME"

echo "--- an expired account, with the right password ---"
chage -E 0 "$USER_NAME"
mark=$(log_mark)
refused "$PASSWORD" "invalid account"
chage -E -1 "$USER_NAME"

echo "--- a password that has to be changed first ---"
chage -d 0 "$USER_NAME"
mark=$(log_mark)
refused "$PASSWORD" "invalid account"
chage -d "$(date +%Y-%m-%d)" "$USER_NAME"

echo "--- and the account restored lets the right password in again ---"
let_in

if [ "$HELPER" = on ]; then
	echo "--- the helper answered, not the worker ---"
	if grep -q 'PAM helper [0-9]* started' "$WORK/logs/error.log"; then
		echo "  $(grep -o 'PAM helper [0-9]* started' "$WORK/logs/error.log" | head -1)"
	else
		note "auth_pam_helper is on and no helper said it started"
	fi
fi

echo "--- the password is in no log ---"
# The plain password, which is also part of the wrong one the second case
# sends.  nginx's own debug log carries the Authorization header as the
# client sent it, base64 and all; that is nginx's and not this module's,
# and it is why a debug log is no place for a server with real users.
if grep -rlF "$PASSWORD" "$WORK/logs" > "$WORK/out/leak" 2>/dev/null; then
	note "the password is in $(tr '\n' ' ' < "$WORK/out/leak")"
else
	echo "  not in $(find "$WORK/logs" -name '*.log' | wc -l | tr -d ' ') log files, debug level included"
fi
if command -v journalctl > /dev/null 2>&1 &&
	journalctl -q --since "@$started" > "$WORK/out/journal" 2>/dev/null
then
	if grep -qF "$PASSWORD" "$WORK/out/journal"; then
		note "the password is in the journal"
	else
		echo "  not in the journal either, $(wc -l < "$WORK/out/journal" | tr -d ' ') lines since the start"
	fi
else
	echo "  the journal is not readable here, not looked at"
fi

echo "--- nothing in the error log that should not be there ---"
if grep -E '\[alert\]|\[emerg\]|exited on signal' "$WORK/logs/error.log"; then
	note "the log carries an alert, an emerg or a worker that died"
else
	echo "  no alert, no emerg, no signal"
fi

if [ "$fail" -ne 0 ]; then
	echo >&2
	echo "--- the error log, last 40 lines ---" >&2
	tail -40 "$WORK/logs/error.log" >&2 2>/dev/null || true
fi

exit $fail
