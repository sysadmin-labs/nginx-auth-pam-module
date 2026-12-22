# nginx-auth-pam-module

[![Build][build-test-badge]][build-test-link]
[![Lint][lint-badge]][lint-link]
[![CodeQL][codeql-badge]][codeql-link]
[![A/UBSan][sanitizers-badge]][sanitizers-link]
[![Valgrind][valgrind-badge]][valgrind-link]
[![Reload][reload-badge]][reload-link]
[![PAM][pam-badge]][pam-link]
[![Blocking][blocking-badge]][blocking-link]
[![FreeBSD][freebsd-badge]][freebsd-link]

[build-test-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/build-test.yml/badge.svg
[build-test-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/build-test.yml
[lint-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/lint.yml/badge.svg
[lint-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/lint.yml
[codeql-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/codeql.yml/badge.svg
[codeql-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/codeql.yml
[sanitizers-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/sanitizers.yml/badge.svg
[sanitizers-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/sanitizers.yml
[valgrind-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/valgrind.yml/badge.svg
[valgrind-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/valgrind.yml
[reload-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/reload.yml/badge.svg
[reload-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/reload.yml
[pam-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/pam.yml/badge.svg
[pam-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/pam.yml
[blocking-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/blocking.yml/badge.svg
[blocking-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/blocking.yml
[freebsd-badge]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/freebsd.yml/badge.svg
[freebsd-link]: https://github.com/sysadmin-labs/nginx-auth-pam-module/actions/workflows/freebsd.yml

HTTP Basic authentication in nginx against PAM, so a location can be opened
to the accounts the system already knows instead of a password file kept
beside them.

## Requirements

nginx 1.28 or newer, and PAM. On FreeBSD PAM is in the base system; on
Debian and Ubuntu it is `libpam0g-dev`.

## Building

```sh
./configure --add-module=/path/to/nginx-auth-pam-module
```

As a loadable module, `--add-dynamic-module=` and then

```nginx
load_module modules/ngx_http_auth_pam_module.so;
```

## Quick start

```nginx
location /private/ {
    auth_pam              "Restricted";
    auth_pam_service_name "nginx";
}
```

`/etc/pam.d/nginx` decides what counts as a valid account. nginx normally
runs unprivileged, so a stack that reads `/etc/shadow` will not work
without help; LDAP or Kerberos will. `pam_unix` falls back to its helper
`unix_chkpwd` when it cannot read `/etc/shadow` itself, and where that
helper is setuid root, as on Rocky Linux 9, it checks the password of the
user calling it and nobody else's: an unprivileged worker is refused for
every account but its own, with `Authentication service cannot retrieve
authentication info` in the log.

By default PAM runs in the worker, and a worker that waits for PAM serves
nothing else meanwhile. A stack that asks a slow server holds every other
request of that worker for as long, and so does `pam_unix` after a wrong
password: it waits about two seconds before it answers, unless it is
given `nodelay`. `auth_pam_helper on` moves PAM out of the worker, see
below. `ci/blocking.sh` measures both ways.

A request that nginx passes on internally, a directory to its index file
or a `try_files` fallback, goes through the access phase again. A
successful check is kept for the rest of the request and PAM is not asked
a second time, as long as the second location asks the same service with
the same `auth_pam_set_pam_env` and the request carries the same user and
password; anything else is checked again.

## PAM in a helper process

```nginx
http {
    auth_pam_helper  on;
    auth_pam_timeout 10s;
    auth_pam_queue   32;

    server {
        location /private/ {
            auth_pam              "Restricted";
            auth_pam_service_name "nginx";
        }
    }
}
```

With `auth_pam_helper on` every worker starts a process of its own when
it starts, and hands each login to it over a socket pair. The worker goes
on with its other requests meanwhile and takes the request up again when
the answer comes. The helper asks PAM the same way the worker would, one
login after another, so a slow stack still makes the logins of that
worker wait for each other, but nothing else does.

Logins wait in a queue of `auth_pam_queue` while the helper is busy; a
login that finds the queue full is answered 503 at once. A login that has
no answer within `auth_pam_timeout`, counted from the moment it was
queued, is answered 503 as well. A helper that has worked on one login
for `auth_pam_timeout` is killed together with what its PAM stack started,
and a new one takes its place. When the helper fails again and again,
the next start waits, one second after the second failure in a row,
doubling up to 30 seconds; the error log counts every start. A client that
hangs up while its login is in the helper does not stop the login, the
answer is dropped when it comes.

The helper is the worker forked once more without an exec, so it is the
same binary and runs as the same user. It leads a session of its own,
closes every descriptor it inherited except its end of the pair and the
error log, sets every signal back to its default and never uses nginx's
own structures. It leaves when the worker's end of the pair closes: on a
reload, on stop and when the worker dies. A helper still inside PAM at
that moment is given a second, and then killed. The worker clears its
copy of the password as soon as it is sent, the helper its own as soon
as PAM is done with it, and the module writes it into no log, at any
level. nginx's own debug log carries the request headers, base64 encoded
`Authorization` included, so a debug log is to be kept like the password
in any case.

PAM modules that start programs of their own are taken along when the
helper is killed: `unix_chkpwd` is in the helper's process group. `pam_exec`
puts the program it runs into a session of its own; on Linux the helper's
children are looked up in `/proc` and killed with their groups. Elsewhere
only the helper's process group is reached, and a program `pam_exec`
started may outlive the helper.

The helper changes nothing about who may check whose password: it is the
worker's user, and `unix_chkpwd` refuses it for every account but its own
in the same way.

Where PAM needs more than the worker's user, or should not live in nginx
at all, a small local service can do the checking, and nginx can ask it
with `auth_request`, from `ngx_http_auth_request_module`, which nginx
builds with `--with-http_auth_request_module`:

```nginx
location /private/ {
    auth_request /auth;
}

location = /auth {
    internal;
    proxy_pass              http://unix:/run/pam-check.sock;
    proxy_pass_request_body off;
    proxy_set_header        Content-Length "";
}
```

The service gets the `Authorization` header with the subrequest and
answers 200 or 401, with its own `WWW-Authenticate`, which nginx passes
on. It can run with whatever rights PAM needs, and its own limits decide
how many logins wait. That service is
not part of this module.

## Directives

### auth\_pam

|Syntax |`auth_pam realm \| off`|
|-------|---|
|Default|`off`|
|Context|http, server, location, limit\_except|

The realm to send in `WWW-Authenticate`, which switches the module on.
`off` switches it off again in a nested location. The realm is taken as
it is written; it may not contain variables.

### auth\_pam\_service\_name

|Syntax |`auth_pam_service_name name`|
|-------|---|
|Default|`nginx`|
|Context|http, server, location, limit\_except|

The PAM service to authenticate against, meaning the file of that name
under `/etc/pam.d`.

### auth\_pam\_set\_pam\_env

|Syntax |`auth_pam_set_pam_env on \| off`|
|-------|---|
|Default|`off`|
|Context|http, server, location, limit\_except|

Pass two of the request's details into the PAM environment, so a module
in the stack can see them: `REQUEST`, the request line, and `HOST`, the
`Host` header, which is left out when the request has none. The client's
address goes to PAM as `PAM_RHOST` in any case.

### auth\_pam\_helper

|Syntax |`auth_pam_helper on \| off`|
|-------|---|
|Default|`off`|
|Context|http, server, location, limit\_except|

Ask PAM in a helper process instead of in the worker, see above. A worker
starts its helper only when at least one location with `auth_pam` has it
on; a location can keep it off when the rest has it on.

### auth\_pam\_timeout

|Syntax |`auth_pam_timeout time`|
|-------|---|
|Default|`10s`|
|Context|http, server, location, limit\_except|

How long a login may take through the helper, from the moment it is
queued, before it is answered 503, and how long the helper may work on
one login before it is killed. More than 0. Without the helper PAM takes
as long as it takes.

### auth\_pam\_queue

|Syntax |`auth_pam_queue number`|
|-------|---|
|Default|`32`|
|Context|http|

How many logins may wait for the helper of one worker, besides the one it
is working on. A login beyond that is answered 503. 0 to 65536.

## Testing

```sh
ci/build.sh 1.30.6 /tmp/nginx-test
TEST_NGINX_BINARY=/tmp/nginx-test/sbin/nginx prove -r t/
ci/reload.sh /tmp/nginx-test/sbin/nginx
```

The suite does not authenticate anybody, which would need a PAM service
and an account on the machine running it. It asks what nginx accepts, and
that a request without credentials is refused with this module's realm in
the challenge.

Three more scripts need PAM services of their own, `ci/pam.sh` an account
as well, and all of them have to run as root:

```sh
sudo ci/pam.sh /tmp/nginx-test/sbin/nginx
sudo env PAM_HELPER=on ci/pam.sh /tmp/nginx-test/sbin/nginx
sudo ci/blocking.sh /tmp/nginx-test/sbin/nginx
sudo env BLOCKING_HELPER=on BLOCKING_EXPECT=does-not-block \
    ci/blocking.sh /tmp/nginx-test/sbin/nginx
sudo ci/helper.sh /tmp/nginx-test/sbin/nginx
```

`ci/pam.sh` logs a user in and checks that a wrong password, an unknown
user, a locked account, an expired account and a password that has to be
changed are refused, and that the password is in no log. `ci/blocking.sh`
measures how long an unrelated request waits behind a slow PAM stack in a
single worker, and holds each way of asking PAM to its verdict: blocks
without the helper, does not block with it. `ci/helper.sh` hangs a PAM
stack past `auth_pam_timeout`, fills the queue, hangs up, kills the helper
and its worker from outside, reloads and stops nginx in the middle of a
login, and checks each time that the answer is right and that nothing is
left behind; it also looks at what the helper keeps open, and needs
`/proc` for that. Between them they create a user `ngxpamtest` and the
services `/etc/pam.d/nginx-pamtest`, `nginx-slowtest`,
`nginx-slowtest-unix` and `nginx-helpertest-quick`, `-slow` and `-hang`,
refuse to touch any of them that they did not create themselves, and
remove all of it again when they end. Nothing else on the machine is
changed.

## License

BSD 2-Clause. See `LICENSE`.
