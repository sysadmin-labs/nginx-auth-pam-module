# The directives parse, and the refusals happen where they should.
#
# None of this authenticates anybody: that needs a PAM service and a user,
# which belongs in a test on a machine that has both.  What is asked here
# is what nginx accepts, and that the module refuses a request before it
# ever reaches PAM when there are no credentials.
#
# Note what the protected locations do NOT have: a "return".  return runs
# in the rewrite phase, before the access phase this module sits in, so a
# location with one answers without ever asking the module.  The locations
# below serve a file instead, which happens after access.
#
# The last tests do the same with auth_pam_helper on: the refusal has to
# come back the same way when the answer comes from the helper process,
# and auth_pam_timeout and auth_pam_queue refuse what they cannot take.

use Test::Nginx::Socket 'no_plan';

repeat_each(1);
run_tests();

__DATA__

=== TEST 1: every directive at once
--- config
    location /t {
        auth_pam              "test realm";
        auth_pam_service_name "nginx-test";
        auth_pam_set_pam_env  on;
        root                  html;
    }
--- request
GET /t
--- error_code: 401



=== TEST 2: the realm comes back in the challenge
--- config
    location /t {
        auth_pam              "a realm of its own";
        auth_pam_service_name "nginx-test";
        root                  html;
    }
--- request
GET /t
--- error_code: 401
--- response_headers
WWW-Authenticate: Basic realm="a realm of its own"



=== TEST 3: off turns it off
--- config
    location /t {
        auth_pam off;
        return 200 "through\n";
    }
--- request
GET /t
--- response_body
through
--- error_code: 200



=== TEST 4: a nested location inherits the realm
--- config
    location /outer {
        auth_pam              "inherited realm";
        auth_pam_service_name "nginx-test";

        location /outer/inner {
            root html;
        }
    }
--- request
GET /outer/inner
--- error_code: 401
--- response_headers
WWW-Authenticate: Basic realm="inherited realm"



=== TEST 5: credentials PAM cannot know are refused, not let through
--- config
    location /t {
        auth_pam              "test realm";
        auth_pam_service_name "nginx-no-such-service";
        root                  html;
    }
--- more_headers
Authorization: Basic bm9ib2R5Ondyb25n
--- request
GET /t
# 401 and not 403: PAM refused, and the module asks again rather than
# forbidding, which is what HTTP basic authentication is supposed to do.
# What matters here is that the request did not get through to the file.
--- error_code: 401



=== TEST 6: credentials with the PAM environment turned on
--- config
    location /t {
        auth_pam              "env realm";
        auth_pam_service_name "nginx-no-such-service";
        auth_pam_set_pam_env  on;
        root                  html;
    }
--- more_headers
Authorization: Basic bm9ib2R5Ondyb25n
--- request
GET /t
# This is the one case that reaches set_to_pam_env, which builds
# "KEY=value" into a buffer of its own.  The status is the same 401 as
# without the flag; what this case is for is to walk that code at all, so
# the sanitizers and valgrind have something to look at.
--- error_code: 401



=== TEST 7: HTTP/1.0 without a Host header does not take the worker down
--- config
    location /t {
        auth_pam              "env realm";
        auth_pam_service_name "nginx-no-such-service";
        auth_pam_set_pam_env  on;
        root                  html;
    }
--- raw_request eval
"GET /t HTTP/1.0\r\nAuthorization: Basic bm9ib2R5Ondyb25n\r\n\r\n"
# HTTP/1.1 requires a Host header and nginx refuses a request without
# one, but HTTP/1.0 does not, so r->headers_in.host is NULL here.  With
# auth_pam_set_pam_env on, dereferencing it segfaulted the worker -- no
# answer at all, reachable from the network.
--- response_body_like: 401 Authorization Required
--- error_code: 401



=== TEST 8: the helper refuses what PAM cannot know, with one challenge
--- http_config
    auth_pam_helper on;
--- config
    location /t {
        auth_pam              "helper realm";
        auth_pam_service_name "nginx-no-such-service";
        root                  html;
    }
--- more_headers
Authorization: Basic bm9ib2R5Ondyb25n
--- request
GET /t
# The answer comes from the helper process and the access phase is taken
# up again when it does.  One WWW-Authenticate and not two: the refusal
# sets it once, before the phase is left, and not again on the way back.
--- error_code: 401
--- raw_response_headers_like: \r\nWWW-Authenticate: Basic realm="helper realm"\r\n
--- raw_response_headers_unlike: (?s)WWW-Authenticate.*WWW-Authenticate
--- error_log eval
qr/PAM helper \d+ started/
--- no_error_log
[alert]



=== TEST 9: HTTP/1.0 without a Host header through the helper
--- http_config
    auth_pam_helper on;
--- config
    location /t {
        auth_pam              "env realm";
        auth_pam_service_name "nginx-no-such-service";
        auth_pam_set_pam_env  on;
        root                  html;
    }
--- raw_request eval
"GET /t HTTP/1.0\r\nAuthorization: Basic bm9ib2R5Ondyb25n\r\n\r\n"
# The worker sends the helper no host then, and the helper puts none
# into the PAM environment.
--- response_body_like: 401 Authorization Required
--- error_code: 401



=== TEST 10: a location can keep the helper off when the rest has it on
--- http_config
    auth_pam_helper on;
--- config
    location /t {
        auth_pam              "sync realm";
        auth_pam_service_name "nginx-no-such-service";
        auth_pam_helper       off;
        root                  html;
    }
--- more_headers
Authorization: Basic bm9ib2R5Ondyb25n
--- request
GET /t
--- error_code: 401
--- no_error_log
PAM helper



=== TEST 11: auth_pam_timeout has to be more than nothing
--- config
    location /t {
        auth_pam         "test realm";
        auth_pam_helper  on;
        auth_pam_timeout 0;
        root             html;
    }
--- request
GET /t
--- must_die
--- error_log
"auth_pam_timeout" directive must be more than 0



=== TEST 12: auth_pam_timeout takes a time and nothing else
--- config
    location /t {
        auth_pam         "test realm";
        auth_pam_helper  on;
        auth_pam_timeout soon;
        root             html;
    }
--- request
GET /t
--- must_die
--- error_log
"auth_pam_timeout" directive invalid value



=== TEST 13: auth_pam_queue belongs to the http block only
--- config
    location /t {
        auth_pam        "test realm";
        auth_pam_helper on;
        auth_pam_queue  8;
        root            html;
    }
--- request
GET /t
--- must_die
--- error_log
"auth_pam_queue" directive is not allowed here



=== TEST 14: auth_pam_queue takes a number up to 65536
--- http_config
    auth_pam_queue 65537;
--- config
    location /t {
        auth_pam        "test realm";
        auth_pam_helper on;
        root            html;
    }
--- request
GET /t
--- must_die
--- error_log
value must be between 0 and 65536
