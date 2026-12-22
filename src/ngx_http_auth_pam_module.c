/*
 * Copyright (C) 2008-2023 Sergio Talens-Oliag <sto@mixinet.net>
 *
 * Based on nginx's 'ngx_http_auth_basic_module.c' by Igor Sysoev and apache's
 * 'mod_auth_pam.c' by Ingo Luetkebolhe.
 *
 * File: ngx_http_auth_pam_module.c
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <security/pam_appl.h>

#define NGX_PAM_SERVICE_NAME    "nginx"

/*
 * A successful check, kept for the rest of the request.  An internal
 * redirect, such as the index module turning /dir/ into /dir/index.html,
 * try_files or error_page, runs the access phase again, and nginx clears
 * every module's request context on the way, so a context alone cannot
 * carry the result across.  The pool cleanup list survives the redirect,
 * and ngx_http_realip_module finds its own state there for the same
 * reason; this does the same.
 *
 * The result holds only for the same question: the same service, the
 * same choice about the PAM environment, and the same user and password.
 * Anything else is asked again.  The copies are cleared when the request
 * is freed.
 */
typedef struct {
    ngx_str_t   service;
    ngx_flag_t  set_pam_env;
    ngx_str_t   user;
    ngx_str_t   passwd;
} ngx_http_auth_pam_passed_t;


/*
 * One PAM transaction, as C strings.  The worker fills it from the request
 * when it asks PAM itself, the helper process from what the worker sent.
 */
typedef struct {
    const char  *service;
    const char  *user;
    const char  *password;
    const char  *rhost;
    const char  *request;       /* only with auth_pam_set_pam_env */
    const char  *host;          /* NULL when there was no Host header */
    ngx_uint_t   set_env;
} ngx_http_auth_pam_query_t;


/* how far a transaction got */
#define NGX_HTTP_AUTH_PAM_PASSED     0
#define NGX_HTTP_AUTH_PAM_START      1
#define NGX_HTTP_AUTH_PAM_RHOST      2
#define NGX_HTTP_AUTH_PAM_AUTH       3
#define NGX_HTTP_AUTH_PAM_ACCT       4
#define NGX_HTTP_AUTH_PAM_NOMEM      5

#define NGX_HTTP_AUTH_PAM_TEXT_LEN   256
#define NGX_HTTP_AUTH_PAM_MSG_LEN    512
#define NGX_HTTP_AUTH_PAM_MSGS       16

typedef struct {
    int          stage;
    int          rc;
    size_t       text_len;
    u_char       text[NGX_HTTP_AUTH_PAM_TEXT_LEN];

    /*
     * What the stack said through the conversation.  In the worker it is
     * logged as it comes, under the request's log; the helper has no log
     * and hands it back with the answer instead.
     */
    ngx_log_t   *log;
    ngx_uint_t   nmsgs;
    ngx_uint_t   dropped;
    int          style[NGX_HTTP_AUTH_PAM_MSGS];
    size_t       msg_len[NGX_HTTP_AUTH_PAM_MSGS];
    u_char       msg[NGX_HTTP_AUTH_PAM_MSGS][NGX_HTTP_AUTH_PAM_MSG_LEN];
} ngx_http_auth_pam_result_t;


typedef struct {
    const ngx_http_auth_pam_query_t  *query;
    ngx_http_auth_pam_result_t       *result;
} ngx_http_auth_pam_conv_t;


/*
 * The helper process.
 *
 * pam_authenticate() does not return before every module of the stack
 * has, and while it runs in a worker that worker serves nobody else.
 * With auth_pam_helper on, each worker starts a process of its own and
 * hands every transaction to it over a socket pair, so that the worker
 * goes on with its other requests and picks the answer up when it comes.
 *
 * The helper is a fork of the worker without an exec.  It is forked twice,
 * so that it is not the worker's child: nginx's SIGCHLD handler reaps
 * every child of a worker and would race any waitpid() here, and a child
 * killed on its deadline would be logged as an alert.  The helper is the
 * leader of a session and process group of its own, which terminal
 * signals meant for nginx do not reach and which kill(-pid) reaches
 * together with what the PAM stack starts in it, unix_chkpwd for one.
 * Linux-PAM's pam_exec puts the program it runs into a session of its
 * own; on Linux the helper's children are looked up in /proc before it is
 * killed, so that those go with it.
 *
 * It closes every descriptor it inherited except its end of the pair and
 * the error log on stderr, sets every signal back to its default, runs
 * one transaction at a time and never touches nginx's structures, its
 * log included.  It leaves when the worker's end of the pair closes.
 *
 * The frames, all integers in the machine's own byte order, since both
 * ends are the same binary on the same machine:
 *
 *   worker to helper  u32 length, u32 sequence, u32 flags, then service,
 *                     user, password, rhost, request and host, each as
 *                     u32 length, the bytes and a terminating zero
 *   helper to worker  u32 length, u32 type, u32 sequence, i32 stage,
 *                     i32 PAM code, the text of pam_strerror(), u32 count
 *                     and that many messages of the conversation, each
 *                     i32 style and a string, then u32 messages dropped
 *
 * The first frame a helper sends is a hello, with its pid in the place
 * of the PAM code.  Both sides clear the password from their buffers as
 * soon as they are done with it.
 */

#define NGX_HTTP_AUTH_PAM_HELLO      1
#define NGX_HTTP_AUTH_PAM_ANSWER     2

#define NGX_HTTP_AUTH_PAM_ENV        1
#define NGX_HTTP_AUTH_PAM_HOST       2

#define NGX_HTTP_AUTH_PAM_FRAME_MAX  (256 * 1024)
#define NGX_HTTP_AUTH_PAM_IN_MAX     (16 * 1024)

/* the helper's end of the pair, once it has moved it there */
#define NGX_HTTP_AUTH_PAM_FD         3

/* how long a worker that exits gives its helper, in milliseconds */
#define NGX_HTTP_AUTH_PAM_IDLE_GRACE  3000
#define NGX_HTTP_AUTH_PAM_GRACE       1000

/* the longest pause between two starts of a helper that keeps failing */
#define NGX_HTTP_AUTH_PAM_BACKOFF_MAX  30000


typedef struct ngx_http_auth_pam_job_s  ngx_http_auth_pam_job_t;

/* the request's side of a transaction handed to the helper */
typedef struct {
    ngx_http_auth_pam_job_t        *job;
    ngx_int_t                       status;
    ngx_event_t                     wake;
    ngx_http_event_handler_pt       read_event_handler;
    unsigned                        done:1;
    unsigned                        remembered:1;
} ngx_http_auth_pam_ctx_t;

/*
 * The worker's side.  A job outlives its request when the client goes
 * away while the helper works on it; the answer is then dropped.
 */
struct ngx_http_auth_pam_job_s {
    ngx_queue_t                     queue;
    ngx_http_request_t             *request;
    ngx_http_auth_pam_ctx_t        *ctx;
    ngx_event_t                     deadline;
    ngx_msec_t                      timeout;
    uint32_t                        seq;
    unsigned                        waiting:1;
    size_t                          len;
    u_char                         *frame;
};

typedef struct {
    ngx_connection_t               *connection;
    ngx_pid_t                       pid;        /* -1 until the hello */
    ngx_queue_t                     waiting;
    ngx_uint_t                      nwaiting;
    ngx_uint_t                      queue_max;
    ngx_http_auth_pam_job_t        *current;
    size_t                          sent;
    ngx_event_t                     busy;
    ngx_event_t                     respawn;
    ngx_uint_t                      failures;   /* in a row */
    ngx_uint_t                      restarts;
    uint32_t                        seq;
    size_t                          in_len;
    u_char                          in[NGX_HTTP_AUTH_PAM_IN_MAX];
    unsigned                        initialized:1;
    unsigned                        ready:1;
} ngx_http_auth_pam_helper_t;


/* Module configuration struct */
typedef struct {
    ngx_int_t   queue;          /* auth_pam_queue */
    ngx_flag_t  helper;         /* some location uses the helper */
} ngx_http_auth_pam_main_conf_t;

typedef struct {
    ngx_str_t   realm;          /* http basic auth realm */
    ngx_str_t   service_name;   /* pam service name */
    ngx_flag_t  set_pam_env;    /* flag that indicates if we should export
                                   variables to PAM or NOT */
    ngx_flag_t  helper;         /* auth_pam_helper */
    ngx_msec_t  timeout;        /* auth_pam_timeout */
} ngx_http_auth_pam_loc_conf_t;

/* Module handler */
static ngx_int_t ngx_http_auth_pam_handler(ngx_http_request_t *r);

static ngx_int_t ngx_http_auth_pam_authenticate(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf);
static void ngx_http_auth_pam_run(const ngx_http_auth_pam_query_t *q,
    ngx_http_auth_pam_result_t *res);
static ngx_int_t ngx_http_auth_pam_conclude(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf, ngx_http_auth_pam_result_t *res);

static ngx_int_t ngx_http_auth_pam_passed(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf);
static ngx_int_t ngx_http_auth_pam_remember(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf);
static void ngx_http_auth_pam_forget(void *data);

static ngx_int_t ngx_http_auth_pam_enqueue(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf);
static void ngx_http_auth_pam_detach(void *data);
static void ngx_http_auth_pam_finish(ngx_http_auth_pam_job_t *job,
    ngx_int_t status);
static void ngx_http_auth_pam_wake(ngx_event_t *ev);
static void ngx_http_auth_pam_deadline(ngx_event_t *ev);
static void ngx_http_auth_pam_free_job(ngx_http_auth_pam_job_t *job);

static void ngx_http_auth_pam_helper_init(ngx_http_auth_pam_helper_t *h,
    ngx_int_t queue, ngx_log_t *log);
static ngx_int_t ngx_http_auth_pam_helper_spawn(ngx_http_auth_pam_helper_t *h,
    ngx_log_t *log);
static void ngx_http_auth_pam_helper_restart(ngx_http_auth_pam_helper_t *h);
static void ngx_http_auth_pam_helper_kill(ngx_pid_t pid, ngx_log_t *log);
static void ngx_http_auth_pam_helper_lost(ngx_http_auth_pam_helper_t *h,
    char *why);
static void ngx_http_auth_pam_helper_dispatch(ngx_http_auth_pam_helper_t *h);
static void ngx_http_auth_pam_helper_read(ngx_event_t *rev);
static void ngx_http_auth_pam_helper_write(ngx_event_t *wev);
static ngx_int_t ngx_http_auth_pam_helper_answer(ngx_http_auth_pam_helper_t *h,
    u_char *p, size_t len);
static void ngx_http_auth_pam_helper_busy(ngx_event_t *ev);
static void ngx_http_auth_pam_helper_respawn(ngx_event_t *ev);
static void ngx_http_auth_pam_helper_main(int fd);

static ngx_int_t ngx_http_auth_pam_set_realm(ngx_http_request_t *r,
                                             ngx_str_t *realm);

static void *ngx_http_auth_pam_create_main_conf(ngx_conf_t *cf);
static char *ngx_http_auth_pam_init_main_conf(ngx_conf_t *cf, void *conf);
static void *ngx_http_auth_pam_create_loc_conf(ngx_conf_t *cf);

static char *ngx_http_auth_pam_merge_loc_conf(ngx_conf_t *cf,
                                              void *parent, void *child);

static ngx_int_t ngx_http_auth_pam_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_auth_pam_init_process(ngx_cycle_t *cycle);
static void ngx_http_auth_pam_exit_process(ngx_cycle_t *cycle);

static char *ngx_http_auth_pam(ngx_conf_t *cf, void *post, void *data);
static char *ngx_http_auth_pam_check_timeout(ngx_conf_t *cf, void *post,
    void *data);

static ngx_conf_post_handler_pt  ngx_http_auth_pam_p = ngx_http_auth_pam;

static ngx_conf_post_t  ngx_http_auth_pam_timeout_p =
    { ngx_http_auth_pam_check_timeout };

static ngx_conf_num_bounds_t  ngx_http_auth_pam_queue_bounds =
    { ngx_conf_check_num_bounds, 0, 65536 };

static int ngx_auth_pam_talker(int num_msg, const struct pam_message ** msg,
                               struct pam_response ** resp, void *appdata_ptr);

static ngx_command_t  ngx_http_auth_pam_commands[] = {

    { ngx_string("auth_pam"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LMT_CONF
                        |NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_pam_loc_conf_t, realm),
      &ngx_http_auth_pam_p },

    { ngx_string("auth_pam_service_name"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LMT_CONF
                        |NGX_CONF_TAKE1,
      ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_pam_loc_conf_t, service_name),
      NULL },

    { ngx_string("auth_pam_set_pam_env"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LMT_CONF
                        |NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_pam_loc_conf_t, set_pam_env),
      NULL },

    { ngx_string("auth_pam_helper"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LMT_CONF
                        |NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_pam_loc_conf_t, helper),
      NULL },

    { ngx_string("auth_pam_timeout"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LMT_CONF
                        |NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_pam_loc_conf_t, timeout),
      &ngx_http_auth_pam_timeout_p },

    { ngx_string("auth_pam_queue"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_MAIN_CONF_OFFSET,
      offsetof(ngx_http_auth_pam_main_conf_t, queue),
      &ngx_http_auth_pam_queue_bounds },

    ngx_null_command
};


static ngx_http_module_t  ngx_http_auth_pam_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_auth_pam_init,                /* postconfiguration */

    ngx_http_auth_pam_create_main_conf,    /* create main configuration */
    ngx_http_auth_pam_init_main_conf,      /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_auth_pam_create_loc_conf,     /* create location configuration */
    ngx_http_auth_pam_merge_loc_conf       /* merge location configuration */
};


ngx_module_t  ngx_http_auth_pam_module = {
    NGX_MODULE_V1,
    &ngx_http_auth_pam_module_ctx,         /* module context */
    ngx_http_auth_pam_commands,            /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    ngx_http_auth_pam_init_process,        /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    ngx_http_auth_pam_exit_process,        /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


/* one per worker process */
static ngx_http_auth_pam_helper_t  ngx_http_auth_pam_helper_state;


/*
 * Function to free PAM_CONV responses if an error is returned.
 */
static void
free_resp(int num_msg, struct pam_response *response)
{
    int i;
    if (response == NULL)
        return;
    for (i = 0; i < num_msg; i++) {
        if (response[i].resp) {
            /* clear before freeing -- may be a password */
            ngx_explicit_memzero(response[i].resp, strlen(response[i].resp));
            free(response[i].resp);
            response[i].resp = NULL;
        }
    }
    free(response);
}

/*
 * Keep a message of the conversation, or log it right away when there is
 * a log to log it to.
 */
static void
ngx_http_auth_pam_said(ngx_http_auth_pam_result_t *res, int style,
    const char *text)
{
    size_t      n;
    ngx_uint_t  level;

    if (text == NULL) {
        text = "";
    }

    if (res->log) {
        level = (style == PAM_ERROR_MSG) ? NGX_LOG_ERR : NGX_LOG_INFO;
        ngx_log_error(level, res->log, 0, "PAM: \'%s\'.", text);
        return;
    }

    if (res->nmsgs == NGX_HTTP_AUTH_PAM_MSGS) {
        res->dropped++;
        return;
    }

    n = ngx_strlen(text);
    if (n > NGX_HTTP_AUTH_PAM_MSG_LEN) {
        n = NGX_HTTP_AUTH_PAM_MSG_LEN;
    }

    res->style[res->nmsgs] = style;
    res->msg_len[res->nmsgs] = n;
    ngx_memcpy(res->msg[res->nmsgs], text, n);
    res->nmsgs++;
}

/*
 * ngx_auth_pam_talker: supply authentication information to PAM when asked
 *
 * Assumptions:
 *   A password is asked for by requesting input without echoing
 *   A username is asked for by requesting input _with_ echoing
 */
static int
ngx_auth_pam_talker(int num_msg, const struct pam_message ** msg,
                    struct pam_response ** resp, void *appdata_ptr)
{
    int  i;
    ngx_http_auth_pam_conv_t  *cd;
    struct pam_response  *response;

    cd = (ngx_http_auth_pam_conv_t *) appdata_ptr;
    response = NULL;

    /* parameter sanity checking */
    if (!resp || !msg || !cd || num_msg <= 0)
        return PAM_CONV_ERR;

    /* allocate memory to store response */
    response = malloc(num_msg * sizeof(struct pam_response));
    if (!response)
        return PAM_CONV_ERR;

    /* copy values */
    for (i = 0; i < num_msg; i++) {
        /* initialize to safe values */
        response[i].resp_retcode = 0;
        response[i].resp = 0;

        /* select response based on requested output style */
        switch (msg[i]->msg_style) {
        case PAM_PROMPT_ECHO_ON:
            /* on memory allocation failure, auth fails */
            response[i].resp = strdup(cd->query->user);
            break;
        case PAM_PROMPT_ECHO_OFF:
            response[i].resp = strdup(cd->query->password);
            break;
        case PAM_ERROR_MSG:
        case PAM_TEXT_INFO:
            ngx_http_auth_pam_said(cd->result, msg[i]->msg_style,
                                   msg[i]->msg);
            break;
        default:
            free_resp(i, response);
            return PAM_CONV_ERR;
        }
    }
    /* everything okay, set PAM response values */
    *resp = response;
    return PAM_SUCCESS;
}

static ngx_int_t
ngx_http_auth_pam_handler(ngx_http_request_t *r)
{
    ngx_int_t  rc;
    ngx_http_auth_pam_ctx_t  *ctx;
    ngx_http_auth_pam_loc_conf_t  *alcf;

    alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_pam_module);

    if (alcf->realm.len == 0) {
        return NGX_DECLINED;
    }

    /*
     * Back here with a transaction handed to the helper: still waiting,
     * or woken up with the answer.
     */
    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_pam_module);

    if (ctx) {
        if (!ctx->done) {
            return NGX_AGAIN;
        }

        switch (ctx->status) {

        case NGX_OK:
            if (!ctx->remembered) {
                ctx->remembered = 1;
                if (ngx_http_auth_pam_remember(r, alcf) != NGX_OK) {
                    return NGX_HTTP_INTERNAL_SERVER_ERROR;
                }
            }
            return NGX_OK;

        default:
            /* a refusal has its WWW-Authenticate header already */
            return ctx->status;
        }
    }

    /* Decode http auth user and passwd, leaving values on the request */
    rc = ngx_http_auth_basic_user(r);

    if (rc == NGX_DECLINED) {
        return ngx_http_auth_pam_set_realm(r, &alcf->realm);
    }

    if (rc == NGX_ERROR) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (r->internal && ngx_http_auth_pam_passed(r, alcf)) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "PAM: user '%V' already passed for this request",
                       &r->headers_in.user);
        return NGX_OK;
    }

    if (alcf->helper) {
        return ngx_http_auth_pam_enqueue(r, alcf);
    }

    /* Check user & password using PAM */
    rc = ngx_http_auth_pam_authenticate(r, alcf);

    if (rc == NGX_OK && ngx_http_auth_pam_remember(r, alcf) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return rc;
}


/*
 * Has this request passed the same check before an internal redirect?
 */
static ngx_int_t
ngx_http_auth_pam_passed(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf)
{
    ngx_pool_cleanup_t          *cln;
    ngx_http_auth_pam_passed_t  *p;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {

        if (cln->handler != ngx_http_auth_pam_forget) {
            continue;
        }

        p = cln->data;

        if (p->set_pam_env == alcf->set_pam_env
            && p->service.len == alcf->service_name.len
            && ngx_memcmp(p->service.data, alcf->service_name.data,
                          p->service.len) == 0
            && p->user.len == r->headers_in.user.len
            && ngx_memcmp(p->user.data, r->headers_in.user.data,
                          p->user.len) == 0
            && p->passwd.len == r->headers_in.passwd.len
            && ngx_memcmp(p->passwd.data, r->headers_in.passwd.data,
                          p->passwd.len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


static ngx_int_t
ngx_http_auth_pam_remember(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf)
{
    u_char                      *d;
    ngx_pool_cleanup_t          *cln;
    ngx_http_auth_pam_passed_t  *p;

    cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_auth_pam_passed_t)
                                        + r->headers_in.user.len
                                        + r->headers_in.passwd.len);
    if (cln == NULL) {
        return NGX_ERROR;
    }

    p = cln->data;
    d = (u_char *) (p + 1);

    /* the service name belongs to the configuration and outlives us */
    p->service = alcf->service_name;
    p->set_pam_env = alcf->set_pam_env;

    p->user.len = r->headers_in.user.len;
    p->user.data = d;
    d = ngx_cpymem(d, r->headers_in.user.data, p->user.len);

    p->passwd.len = r->headers_in.passwd.len;
    p->passwd.data = d;
    ngx_memcpy(d, r->headers_in.passwd.data, p->passwd.len);

    cln->handler = ngx_http_auth_pam_forget;

    return NGX_OK;
}


static void
ngx_http_auth_pam_forget(void *data)
{
    ngx_http_auth_pam_passed_t  *p = data;

    ngx_explicit_memzero(p->user.data, p->user.len + p->passwd.len);
}

/**
 * create a key value pair from the given key and value string
 *
 * Plain malloc() and not the request's pool: the helper process runs this
 * as well, and it has no pool.  pam_putenv() keeps a copy of its own.
 */
static void set_to_pam_env(pam_handle_t *pamh, const char *key,
                           const char *value)
{
        if (key != NULL && value != NULL) {
                /*
                 * key, '=', value and the terminator.  The size used to be
                 * strlen(key) + strlen(value) + 1, which is one byte short
                 * of what sprintf writes -- a heap overflow of one byte on
                 * every call, whenever auth_pam_set_pam_env is on.
                 */
                size_t size = strlen(key) + 1 + strlen(value) + 1;
                char *key_value_pair = malloc(size);

                /*
                 * And the allocation was not checked: out of memory meant
                 * writing to a null pointer, which is what gcc reports as
                 * a null destination under -Wformat-overflow.
                 */
                if (key_value_pair == NULL) {
                        return;
                }

                ngx_snprintf((u_char *) key_value_pair, size, "%s=%s%Z",
                             key, value);

                pam_putenv(pamh, key_value_pair);
                free(key_value_pair);
        }
}

/**
 * creates a '\0' terminated string from the given ngx_str_t
 *
 * @param source nginx string structure with data and length
 * @param pool pool of the request used for memory allocation
 */
static char* ngx_strncpy_s(ngx_str_t source, ngx_pool_t *pool)
{
        // allocate memory in pool
        char* destination = ngx_palloc(pool, source.len + 1);
        if (destination == NULL) {
                return NULL;
        }
        ngx_memcpy(destination, source.data, source.len);
        // add null terminator
        destination[source.len] = '\0';
        return destination;
}


static void
ngx_http_auth_pam_text(ngx_http_auth_pam_result_t *res, pam_handle_t *pamh,
    int stage, int rc)
{
    const char  *text;

    res->stage = stage;
    res->rc = rc;

    text = pam_strerror(pamh, rc);
    if (text == NULL) {
        text = "";
    }

    res->text_len = ngx_strlen(text);
    if (res->text_len > NGX_HTTP_AUTH_PAM_TEXT_LEN) {
        res->text_len = NGX_HTTP_AUTH_PAM_TEXT_LEN;
    }

    ngx_memcpy(res->text, text, res->text_len);
}


/*
 * The whole of one PAM transaction, pam_start() to pam_end().  The only
 * function that talks to PAM, run by the worker itself or by the helper,
 * and so it uses nothing of nginx but a few string functions.
 */
static void
ngx_http_auth_pam_run(const ngx_http_auth_pam_query_t *q,
    ngx_http_auth_pam_result_t *res)
{
    int                        rc;
    pam_handle_t              *pamh;
    struct pam_conv            conv_info;
    ngx_http_auth_pam_conv_t   cd;

    cd.query = q;
    cd.result = res;

    conv_info.conv = &ngx_auth_pam_talker;
    conv_info.appdata_ptr = (void *) &cd;

    pamh = NULL;

    /* Initialize PAM */
    if ((rc = pam_start(q->service, q->user, &conv_info, &pamh))
        != PAM_SUCCESS)
    {
        ngx_http_auth_pam_text(res, pamh, NGX_HTTP_AUTH_PAM_START, rc);
        return;
    }

    /* send client IP address to PAM */
    if ((rc = pam_set_item(pamh, PAM_RHOST, q->rhost)) != PAM_SUCCESS) {
        ngx_http_auth_pam_text(res, pamh, NGX_HTTP_AUTH_PAM_RHOST, rc);
        /*
         * Every other way out of this function ends the PAM transaction.
         * This one did not, so a failure here left the handle and the PAM
         * modules it had loaded in the worker for the rest of its life.
         */
        pam_end(pamh, rc);
        return;
    }

    if (q->set_env) {
        set_to_pam_env(pamh, "REQUEST", q->request);
        set_to_pam_env(pamh, "HOST", q->host);
    }

    /* try to authenticate user, log error on failure */
    if ((rc = pam_authenticate(pamh,
                               PAM_DISALLOW_NULL_AUTHTOK)) != PAM_SUCCESS) {
        ngx_http_auth_pam_text(res, pamh, NGX_HTTP_AUTH_PAM_AUTH, rc);
        pam_end(pamh, PAM_SUCCESS);
        return;
    }   /* endif authenticate */

    /* check that the account is healthy */
    if ((rc = pam_acct_mgmt(pamh, PAM_DISALLOW_NULL_AUTHTOK)) != PAM_SUCCESS) {
        ngx_http_auth_pam_text(res, pamh, NGX_HTTP_AUTH_PAM_ACCT, rc);
        pam_end(pamh, PAM_SUCCESS);
        return;
    }

    res->stage = NGX_HTTP_AUTH_PAM_PASSED;
    res->rc = PAM_SUCCESS;
    res->text_len = 0;

    pam_end(pamh, PAM_SUCCESS);
}


/*
 * What the answer means for the request, logged the same way whoever
 * asked PAM.
 */
static ngx_int_t
ngx_http_auth_pam_conclude(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf, ngx_http_auth_pam_result_t *res)
{
    switch (res->stage) {

    case NGX_HTTP_AUTH_PAM_PASSED:
        return NGX_OK;

    case NGX_HTTP_AUTH_PAM_START:
        ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                      "PAM: Could not start pam service: %*s",
                      res->text_len, res->text);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;

    case NGX_HTTP_AUTH_PAM_RHOST:
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "PAM: Could not set item PAM_RHOST: %*s",
                       res->text_len, res->text);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;

    case NGX_HTTP_AUTH_PAM_AUTH:
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "PAM: user '%V' - not authenticated: %*s",
                      &r->headers_in.user, res->text_len, res->text);
        return ngx_http_auth_pam_set_realm(r, &alcf->realm);

    case NGX_HTTP_AUTH_PAM_ACCT:
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "PAM: user '%V' - invalid account: %*s",
                      &r->headers_in.user, res->text_len, res->text);
        return ngx_http_auth_pam_set_realm(r, &alcf->realm);

    default:
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
}


/* PAM in the worker itself, as it always has been */
static ngx_int_t
ngx_http_auth_pam_authenticate(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf)
{
    char                        *user, *rhost;
    ngx_http_auth_pam_query_t    q;
    ngx_http_auth_pam_result_t   res;

    user = ngx_strncpy_s(r->headers_in.user, r->pool);
    rhost = ngx_strncpy_s(r->connection->addr_text, r->pool);

    if (user == NULL || rhost == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_memzero(&q, sizeof(ngx_http_auth_pam_query_t));

    q.service = (const char *) alcf->service_name.data;
    q.user = user;
    /* ngx_http_auth_basic_user() leaves it terminated */
    q.password = (const char *) r->headers_in.passwd.data;
    q.rhost = rhost;

    if (alcf->set_pam_env) {
        q.set_env = 1;
        q.request = ngx_strncpy_s(r->request_line, r->pool);

        /*
         * headers_in.host is NULL when the request carried no Host header.
         * HTTP/1.1 requires one and nginx rejects a request without it,
         * but HTTP/1.0 does not, so the field can be NULL here -- and
         * dereferencing it took the worker down.  Reachable from the
         * network by anyone, on any server with auth_pam_set_pam_env on:
         *
         *     printf 'GET /t HTTP/1.0\r\nAuthorization: Basic ...\r\n\r\n'
         *
         * answered nothing at all and the process was gone.
         */
        if (r->headers_in.host != NULL) {
            q.host = ngx_strncpy_s(r->headers_in.host->value, r->pool);
        }
    }

    res.stage = NGX_HTTP_AUTH_PAM_NOMEM;
    res.rc = 0;
    res.text_len = 0;
    res.log = r->connection->log;
    res.nmsgs = 0;
    res.dropped = 0;

    ngx_http_auth_pam_run(&q, &res);

    return ngx_http_auth_pam_conclude(r, alcf, &res);
}


/* ------------------------------------------------- the worker's side */


static u_char *
ngx_http_auth_pam_put32(u_char *p, uint32_t v)
{
    ngx_memcpy(p, &v, sizeof(uint32_t));
    return p + sizeof(uint32_t);
}


static u_char *
ngx_http_auth_pam_put_str(u_char *p, u_char *s, size_t len)
{
    p = ngx_http_auth_pam_put32(p, (uint32_t) len);

    /* an absent request line or Host header is NULL, and memcpy() objects */
    if (len) {
        p = ngx_cpymem(p, s, len);
    }

    *p++ = '\0';
    return p;
}


/*
 * Hand the request to the helper and come back when it has answered.
 */
static ngx_int_t
ngx_http_auth_pam_enqueue(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf)
{
    size_t                          len;
    u_char                         *p;
    uint32_t                        flags;
    ngx_str_t                       request, host;
    ngx_pool_cleanup_t             *cln;
    ngx_http_auth_pam_ctx_t        *ctx;
    ngx_http_auth_pam_job_t        *job;
    ngx_http_auth_pam_helper_t     *h;
    ngx_http_auth_pam_main_conf_t  *amcf;

    h = &ngx_http_auth_pam_helper_state;

    if (!h->initialized) {
        /* a configuration that turned the helper on after the start */
        amcf = ngx_http_get_module_main_conf(r, ngx_http_auth_pam_module);
        ngx_http_auth_pam_helper_init(h, amcf->queue, ngx_cycle->log);

        if (ngx_http_auth_pam_helper_spawn(h, ngx_cycle->log) != NGX_OK) {
            h->failures++;
            ngx_http_auth_pam_helper_restart(h);
        }
    }

    if (!(h->ready && h->current == NULL && h->nwaiting == 0)
        && h->nwaiting >= h->queue_max)
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "PAM: user '%V' - %ui requests are waiting for "
                      "the PAM helper already", &r->headers_in.user,
                      h->nwaiting);
        return NGX_HTTP_SERVICE_UNAVAILABLE;
    }

    flags = 0;
    ngx_str_null(&request);
    ngx_str_null(&host);

    if (alcf->set_pam_env) {
        flags |= NGX_HTTP_AUTH_PAM_ENV;
        request = r->request_line;

        /* no Host header in HTTP/1.0, see ngx_http_auth_pam_authenticate */
        if (r->headers_in.host != NULL) {
            flags |= NGX_HTTP_AUTH_PAM_HOST;
            host = r->headers_in.host->value;
        }
    }

    len = 3 * sizeof(uint32_t)
          + 6 * (sizeof(uint32_t) + 1)
          + alcf->service_name.len
          + r->headers_in.user.len
          + r->headers_in.passwd.len
          + r->connection->addr_text.len
          + request.len
          + host.len;

    if (len > NGX_HTTP_AUTH_PAM_FRAME_MAX) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "PAM: user '%V' - a request of %uz bytes is more "
                      "than the PAM helper takes", &r->headers_in.user, len);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_auth_pam_ctx_t));
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    job = ngx_alloc(sizeof(ngx_http_auth_pam_job_t) + len, ngx_cycle->log);
    if (job == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_memzero(job, sizeof(ngx_http_auth_pam_job_t));

    if (++h->seq == 0) {
        h->seq = 1;
    }

    job->seq = h->seq;
    job->frame = (u_char *) (job + 1);
    job->len = len;

    p = ngx_http_auth_pam_put32(job->frame,
                                (uint32_t) (len - sizeof(uint32_t)));
    p = ngx_http_auth_pam_put32(p, job->seq);
    p = ngx_http_auth_pam_put32(p, flags);
    p = ngx_http_auth_pam_put_str(p, alcf->service_name.data,
                                  alcf->service_name.len);
    p = ngx_http_auth_pam_put_str(p, r->headers_in.user.data,
                                  r->headers_in.user.len);
    p = ngx_http_auth_pam_put_str(p, r->headers_in.passwd.data,
                                  r->headers_in.passwd.len);
    p = ngx_http_auth_pam_put_str(p, r->connection->addr_text.data,
                                  r->connection->addr_text.len);
    p = ngx_http_auth_pam_put_str(p, request.data, request.len);
    (void) ngx_http_auth_pam_put_str(p, host.data, host.len);

    job->request = r;
    job->ctx = ctx;
    job->timeout = alcf->timeout;

    job->deadline.handler = ngx_http_auth_pam_deadline;
    job->deadline.data = job;
    job->deadline.log = ngx_cycle->log;

    ngx_add_timer(&job->deadline, alcf->timeout);

    ctx->job = job;
    ctx->wake.handler = ngx_http_auth_pam_wake;
    ctx->wake.data = r;
    ctx->wake.log = r->connection->log;
    ctx->read_event_handler = r->read_event_handler;

    cln->handler = ngx_http_auth_pam_detach;
    cln->data = ctx;

    ngx_http_set_ctx(r, ctx, ngx_http_auth_pam_module);

    /* so that a client who hangs up is noticed while the helper works */
    r->read_event_handler = ngx_http_test_reading;

    ngx_queue_insert_tail(&h->waiting, &job->queue);
    job->waiting = 1;
    h->nwaiting++;

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "PAM: job %uD for user '%V' queued, %ui waiting",
                   job->seq, &r->headers_in.user, h->nwaiting);

    ngx_http_auth_pam_helper_dispatch(h);

    return NGX_AGAIN;
}


/* the request is freed: whatever the helper still says is dropped */
static void
ngx_http_auth_pam_detach(void *data)
{
    ngx_http_auth_pam_ctx_t     *ctx = data;
    ngx_http_auth_pam_job_t     *job;
    ngx_http_auth_pam_helper_t  *h;

    if (ctx->wake.posted) {
        ngx_delete_posted_event(&ctx->wake);
    }

    job = ctx->job;

    if (job == NULL) {
        return;
    }

    ctx->job = NULL;
    job->request = NULL;
    job->ctx = NULL;

    if (job->deadline.timer_set) {
        ngx_del_timer(&job->deadline);
    }

    if (job->waiting) {
        h = &ngx_http_auth_pam_helper_state;
        ngx_queue_remove(&job->queue);
        h->nwaiting--;
        ngx_http_auth_pam_free_job(job);
    }

    /*
     * A job the helper is working on stays where it is; its answer is
     * dropped, and the helper is killed if it takes longer than its time.
     */
}


/* the request has its answer; it carries on from a posted event */
static void
ngx_http_auth_pam_finish(ngx_http_auth_pam_job_t *job, ngx_int_t status)
{
    ngx_http_auth_pam_ctx_t  *ctx;

    ctx = job->ctx;

    job->request = NULL;
    job->ctx = NULL;

    if (job->deadline.timer_set) {
        ngx_del_timer(&job->deadline);
    }

    if (ctx == NULL) {
        return;
    }

    ctx->job = NULL;
    ctx->status = status;
    ctx->done = 1;

    ngx_post_event(&ctx->wake, &ngx_posted_events);
}


static void
ngx_http_auth_pam_wake(ngx_event_t *ev)
{
    ngx_connection_t         *c;
    ngx_http_request_t       *r;
    ngx_http_auth_pam_ctx_t  *ctx;

    r = ev->data;
    c = r->connection;

    ngx_http_set_log_request(c->log, r);

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_pam_module);
    if (ctx) {
        r->read_event_handler = ctx->read_event_handler;
    }

    ngx_http_core_run_phases(r);
    ngx_http_run_posted_requests(c);
}


static void
ngx_http_auth_pam_deadline(ngx_event_t *ev)
{
    ngx_http_auth_pam_job_t     *job;
    ngx_http_auth_pam_helper_t  *h;

    job = ev->data;
    h = &ngx_http_auth_pam_helper_state;

    if (job->request) {
        ngx_log_error(NGX_LOG_ERR, job->request->connection->log, 0,
                      "PAM: user '%V' - no answer from the PAM helper "
                      "within %M ms", &job->request->headers_in.user,
                      job->timeout);
        ngx_http_auth_pam_finish(job, NGX_HTTP_SERVICE_UNAVAILABLE);
    }

    if (job->waiting) {
        ngx_queue_remove(&job->queue);
        h->nwaiting--;
        ngx_http_auth_pam_free_job(job);
    }

    /* the one the helper works on is the busy timer's business */
}


static void
ngx_http_auth_pam_free_job(ngx_http_auth_pam_job_t *job)
{
    if (job->deadline.timer_set) {
        ngx_del_timer(&job->deadline);
    }

    /* it holds the password */
    ngx_explicit_memzero(job->frame, job->len);
    ngx_free(job);
}


static void
ngx_http_auth_pam_helper_init(ngx_http_auth_pam_helper_t *h, ngx_int_t queue,
    ngx_log_t *log)
{
    ngx_queue_init(&h->waiting);

    h->queue_max = queue;
    h->pid = -1;

    h->busy.handler = ngx_http_auth_pam_helper_busy;
    h->busy.data = h;
    h->busy.log = log;
    h->busy.cancelable = 1;

    h->respawn.handler = ngx_http_auth_pam_helper_respawn;
    h->respawn.data = h;
    h->respawn.log = log;
    h->respawn.cancelable = 1;

    h->initialized = 1;
}


static ngx_int_t
ngx_http_auth_pam_helper_spawn(ngx_http_auth_pam_helper_t *h, ngx_log_t *log)
{
    int                fds[2];
    ngx_pid_t          pid;
    ngx_connection_t  *c;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == -1) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "PAM helper: socketpair() failed");
        return NGX_ERROR;
    }

    pid = fork();

    if (pid == -1) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "PAM helper: fork() failed");
        (void) close(fds[0]);
        (void) close(fds[1]);
        return NGX_ERROR;
    }

    if (pid == 0) {
        /*
         * In between: start the helper and leave at once, so that the
         * helper is nobody's child in this worker.  Nothing of nginx is
         * touched here either, not even its log.
         */
        pid = fork();

        if (pid == 0) {
            ngx_http_auth_pam_helper_main(fds[1]);
        }

        _exit(pid == -1 ? 1 : 0);
    }

    /* the process in between is reaped by nginx's own SIGCHLD handler */

    (void) close(fds[1]);

    if (ngx_nonblocking(fds[0]) == -1
        || fcntl(fds[0], F_SETFD, FD_CLOEXEC) == -1)
    {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "PAM helper: fcntl() failed");
        (void) close(fds[0]);
        return NGX_ERROR;
    }

    c = ngx_get_connection(fds[0], log);
    if (c == NULL) {
        (void) close(fds[0]);
        return NGX_ERROR;
    }

    c->data = h;
    c->recv = ngx_recv;
    c->send = ngx_send;
    c->log = log;
    c->read->log = log;
    c->write->log = log;
    c->read->handler = ngx_http_auth_pam_helper_read;
    c->write->handler = ngx_http_auth_pam_helper_write;

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        ngx_close_connection(c);
        return NGX_ERROR;
    }

    h->connection = c;
    h->pid = -1;
    h->ready = 0;
    h->in_len = 0;

    return NGX_OK;
}


/*
 * Start a new helper, at once the first time, and then with a pause that
 * doubles each time it fails again without having answered anything.  A
 * stack that takes longer than the deadline for every request would
 * otherwise have the worker forking all the time.
 */
static void
ngx_http_auth_pam_helper_restart(ngx_http_auth_pam_helper_t *h)
{
    ngx_msec_t  delay;
    ngx_uint_t  shift;

    if (ngx_terminate || (ngx_exiting && h->nwaiting == 0)) {
        return;
    }

    if (h->respawn.timer_set) {
        return;
    }

    if (h->failures <= 1) {
        h->restarts++;

        ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                      "PAM helper: starting a new one, %ui restarts so far",
                      h->restarts);

        if (ngx_http_auth_pam_helper_spawn(h, ngx_cycle->log) == NGX_OK) {
            return;
        }

        h->failures++;
    }

    /* 1, 2, 4, 8, 16 and then 30 seconds */
    shift = (h->failures >= 2) ? h->failures - 2 : 0;
    delay = (shift < 5) ? (ngx_msec_t) 1000 << shift
                        : NGX_HTTP_AUTH_PAM_BACKOFF_MAX;

    ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                  "PAM helper: failed %ui times in a row, next start in "
                  "%M ms, %ui restarts so far", h->failures, delay,
                  h->restarts);

    ngx_add_timer(&h->respawn, delay);
}


static void
ngx_http_auth_pam_helper_respawn(ngx_event_t *ev)
{
    ngx_http_auth_pam_helper_t  *h = ev->data;

    if (ngx_terminate || (ngx_exiting && h->nwaiting == 0)) {
        return;
    }

    h->restarts++;

    ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                  "PAM helper: starting a new one, %ui restarts so far",
                  h->restarts);

    if (ngx_http_auth_pam_helper_spawn(h, ngx_cycle->log) != NGX_OK) {
        h->failures++;
        ngx_http_auth_pam_helper_restart(h);
    }
}


#if (NGX_LINUX)

/*
 * Every process whose parent is the helper, found in /proc/<pid>/stat,
 * is killed, and with it the process group it leads, if it leads one.
 * The name of the program in that file is in parentheses and may hold
 * blanks and parentheses itself, so the fields are read from after the
 * last one.
 */
static void
ngx_http_auth_pam_kill_children(ngx_pid_t parent, ngx_log_t *log)
{
    int             fd, ppid, pgrp;
    char            path[64], buf[512], *p, state;
    ssize_t         n;
    ngx_pid_t       pid;
    DIR            *dir;
    struct dirent  *de;

    dir = opendir("/proc");

    if (dir == NULL) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "PAM helper: opendir(\"/proc\") failed, what the PAM "
                      "stack of helper %P started may outlive it", parent);
        return;
    }

    while ((de = readdir(dir)) != NULL) {

        if (de->d_name[0] < '1' || de->d_name[0] > '9') {
            continue;
        }

        pid = (ngx_pid_t) atoi(de->d_name);

        if (pid <= 0 || pid == parent) {
            continue;
        }

        (void) ngx_sprintf((u_char *) path, "/proc/%P/stat%Z", pid);

        fd = open(path, O_RDONLY);
        if (fd == -1) {
            continue;
        }

        n = read(fd, buf, sizeof(buf) - 1);
        (void) close(fd);

        if (n <= 0) {
            continue;
        }

        buf[n] = '\0';

        p = strrchr(buf, ')');

        if (p == NULL
            || sscanf(p + 1, " %c %d %d", &state, &ppid, &pgrp) != 3
            || (ngx_pid_t) ppid != parent)
        {
            continue;
        }

        if ((ngx_pid_t) pgrp == pid) {
            (void) kill(-pid, SIGKILL);
        }

        (void) kill(pid, SIGKILL);
    }

    (void) closedir(dir);
}

#endif


/*
 * Kill the helper and what its PAM stack started.  The pid is the
 * process group the helper leads, and as long as one process of that
 * group lives, the number cannot be given to anybody else.  So the group
 * is stopped first, which tells whether it is still there and keeps the
 * helper from starting anything new while its children are looked up.
 * If the group is gone, so is the helper, and what it started has been
 * handed to init already, out of reach.
 */
static void
ngx_http_auth_pam_helper_kill(ngx_pid_t pid, ngx_log_t *log)
{
    if (kill(-pid, SIGSTOP) == -1) {
        if (ngx_errno != NGX_ESRCH) {
            ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                          "PAM helper: kill(-%P) failed", pid);
        }
        return;
    }

#if (NGX_LINUX)
    ngx_http_auth_pam_kill_children(pid, log);
#endif

    if (kill(-pid, SIGKILL) == -1 && ngx_errno != NGX_ESRCH) {
        ngx_log_error(NGX_LOG_ALERT, log, ngx_errno,
                      "PAM helper: kill(-%P) failed", pid);
    }
}


/*
 * The helper is gone, or has to go: it ended, it broke the protocol, or
 * it took too long.  It is killed together with what its PAM stack
 * started, so that nothing of that outlives it, and a new one is started.
 */
static void
ngx_http_auth_pam_helper_lost(ngx_http_auth_pam_helper_t *h, char *why)
{
    ngx_pid_t                 pid;
    ngx_http_auth_pam_job_t  *job;

    pid = h->pid;

    if (pid > 0) {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "PAM helper %P %s", pid, why);

        ngx_http_auth_pam_helper_kill(pid, ngx_cycle->log);

    } else {
        ngx_log_error(NGX_LOG_ERR, ngx_cycle->log, 0,
                      "PAM helper %s before it said hello", why);
    }

    if (h->connection) {
        ngx_close_connection(h->connection);
        h->connection = NULL;
    }

    h->pid = -1;
    h->ready = 0;
    h->in_len = 0;

    if (h->busy.timer_set) {
        ngx_del_timer(&h->busy);
    }

    job = h->current;
    h->current = NULL;

    if (job) {
        if (job->request) {
            ngx_log_error(NGX_LOG_ERR, job->request->connection->log, 0,
                          "PAM: user '%V' - the PAM helper went away "
                          "before it answered",
                          &job->request->headers_in.user);
            ngx_http_auth_pam_finish(job, NGX_HTTP_SERVICE_UNAVAILABLE);
        }

        ngx_http_auth_pam_free_job(job);
    }

    h->failures++;

    ngx_http_auth_pam_helper_restart(h);
}


static void
ngx_http_auth_pam_helper_dispatch(ngx_http_auth_pam_helper_t *h)
{
    ngx_queue_t              *q;
    ngx_http_auth_pam_job_t  *job;

    if (h->connection == NULL || !h->ready || h->current
        || ngx_queue_empty(&h->waiting))
    {
        return;
    }

    q = ngx_queue_head(&h->waiting);
    ngx_queue_remove(q);
    h->nwaiting--;

    job = ngx_queue_data(q, ngx_http_auth_pam_job_t, queue);
    job->waiting = 0;

    h->current = job;
    h->sent = 0;

    ngx_add_timer(&h->busy, job->timeout);

    ngx_http_auth_pam_helper_write(h->connection->write);
}


static void
ngx_http_auth_pam_helper_write(ngx_event_t *wev)
{
    ssize_t                      n;
    ngx_connection_t            *c;
    ngx_http_auth_pam_job_t     *job;
    ngx_http_auth_pam_helper_t  *h;

    c = wev->data;
    h = c->data;
    job = h->current;

    if (job == NULL || h->sent == job->len) {
        return;
    }

    while (h->sent < job->len) {
        n = c->send(c, job->frame + h->sent, job->len - h->sent);

        if (n == NGX_AGAIN) {
            if (ngx_handle_write_event(wev, 0) != NGX_OK) {
                ngx_http_auth_pam_helper_lost(h, "cannot be written to");
            }
            return;
        }

        if (n == NGX_ERROR) {
            ngx_http_auth_pam_helper_lost(h, "cannot be written to");
            return;
        }

        h->sent += n;
    }

    /* sent; the helper has its own copy now */
    ngx_explicit_memzero(job->frame, job->len);

    (void) ngx_handle_write_event(wev, 0);
}


static void
ngx_http_auth_pam_helper_read(ngx_event_t *rev)
{
    size_t                       len;
    ssize_t                      n;
    uint32_t                     v;
    ngx_connection_t            *c;
    ngx_http_auth_pam_helper_t  *h;

    c = rev->data;
    h = c->data;

    if (c->close) {
        /* worker_shutdown_timeout; the exit handler does the rest */
        ngx_close_connection(c);
        h->connection = NULL;
        h->ready = 0;
        return;
    }

    for ( ;; ) {
        n = c->recv(c, h->in + h->in_len, NGX_HTTP_AUTH_PAM_IN_MAX - h->in_len);

        if (n == NGX_AGAIN) {
            break;
        }

        if (n == 0 || n == NGX_ERROR) {
            ngx_http_auth_pam_helper_lost(h, "ended unexpectedly");
            return;
        }

        h->in_len += n;

        while (h->in_len >= sizeof(uint32_t)) {
            ngx_memcpy(&v, h->in, sizeof(uint32_t));
            len = v;

            if (len > NGX_HTTP_AUTH_PAM_IN_MAX - sizeof(uint32_t)) {
                ngx_http_auth_pam_helper_lost(h, "sent an answer too long");
                return;
            }

            if (h->in_len < sizeof(uint32_t) + len) {
                break;
            }

            if (ngx_http_auth_pam_helper_answer(h, h->in + sizeof(uint32_t),
                                                len)
                != NGX_OK)
            {
                ngx_http_auth_pam_helper_lost(h, "sent an answer that does "
                                                 "not parse");
                return;
            }

            h->in_len -= sizeof(uint32_t) + len;
            ngx_memmove(h->in, h->in + sizeof(uint32_t) + len, h->in_len);
        }
    }

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_auth_pam_helper_lost(h, "cannot be read from");
        return;
    }

    ngx_http_auth_pam_helper_dispatch(h);
}


static u_char *
ngx_http_auth_pam_get32(u_char *p, u_char *last, uint32_t *v)
{
    if (p == NULL || (size_t) (last - p) < sizeof(uint32_t)) {
        return NULL;
    }

    ngx_memcpy(v, p, sizeof(uint32_t));
    return p + sizeof(uint32_t);
}


static ngx_int_t
ngx_http_auth_pam_helper_answer(ngx_http_auth_pam_helper_t *h, u_char *p,
    size_t len)
{
    u_char                        *last;
    uint32_t                       type, seq, stage, rc, n, i, style, mlen;
    ngx_uint_t                     level;
    ngx_http_request_t            *r;
    ngx_http_auth_pam_job_t       *job;
    ngx_http_auth_pam_result_t     res;
    ngx_http_auth_pam_loc_conf_t  *alcf;

    last = p + len;

    p = ngx_http_auth_pam_get32(p, last, &type);
    p = ngx_http_auth_pam_get32(p, last, &seq);
    p = ngx_http_auth_pam_get32(p, last, &stage);
    p = ngx_http_auth_pam_get32(p, last, &rc);
    p = ngx_http_auth_pam_get32(p, last, &n);

    if (p == NULL || n > NGX_HTTP_AUTH_PAM_TEXT_LEN
        || (size_t) (last - p) < n)
    {
        return NGX_ERROR;
    }

    res.stage = (int) stage;
    res.rc = (int) rc;
    res.text_len = n;
    ngx_memcpy(res.text, p, n);
    p += n;

    if (type == NGX_HTTP_AUTH_PAM_HELLO) {
        if (h->ready || p != last) {
            return NGX_ERROR;
        }

        h->pid = (ngx_pid_t) res.rc;
        h->ready = 1;

        ngx_log_error(NGX_LOG_NOTICE, ngx_cycle->log, 0,
                      "PAM helper %P started", h->pid);
        return NGX_OK;
    }

    job = h->current;

    if (type != NGX_HTTP_AUTH_PAM_ANSWER || !h->ready || job == NULL
        || seq != job->seq || h->sent != job->len)
    {
        return NGX_ERROR;
    }

    /* the messages are logged under the request, as the worker would */

    r = job->request;

    p = ngx_http_auth_pam_get32(p, last, &n);
    if (p == NULL || n > NGX_HTTP_AUTH_PAM_MSGS) {
        return NGX_ERROR;
    }

    for (i = 0; i < n; i++) {
        p = ngx_http_auth_pam_get32(p, last, &style);
        p = ngx_http_auth_pam_get32(p, last, &mlen);

        if (p == NULL || mlen > NGX_HTTP_AUTH_PAM_MSG_LEN
            || (size_t) (last - p) < mlen)
        {
            return NGX_ERROR;
        }

        if (r) {
            level = (style == PAM_ERROR_MSG) ? NGX_LOG_ERR : NGX_LOG_INFO;
            ngx_log_error(level, r->connection->log, 0, "PAM: \'%*s\'.",
                          (size_t) mlen, p);
        }

        p += mlen;
    }

    p = ngx_http_auth_pam_get32(p, last, &n);
    if (p == NULL || p != last) {
        return NGX_ERROR;
    }

    if (r && n) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "PAM: %uD more messages of the conversation dropped",
                      n);
    }

    h->current = NULL;
    h->failures = 0;

    if (h->busy.timer_set) {
        ngx_del_timer(&h->busy);
    }

    if (r) {
        alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_pam_module);
        ngx_http_auth_pam_finish(job,
                                 ngx_http_auth_pam_conclude(r, alcf, &res));

    } else {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, ngx_cycle->log, 0,
                       "PAM: answer to job %uD dropped, its request is gone",
                       job->seq);
    }

    ngx_http_auth_pam_free_job(job);

    return NGX_OK;
}


static void
ngx_http_auth_pam_helper_busy(ngx_event_t *ev)
{
    ngx_http_auth_pam_helper_t  *h = ev->data;
    ngx_http_auth_pam_job_t     *job;

    job = h->current;

    if (job == NULL) {
        return;
    }

    ngx_log_error(NGX_LOG_WARN, ngx_cycle->log, 0,
                  "PAM helper %P has worked on one request for %M ms",
                  h->pid, job->timeout);

    /* the request's own deadline usually comes first, but not always */
    if (job->request) {
        ngx_log_error(NGX_LOG_ERR, job->request->connection->log, 0,
                      "PAM: user '%V' - no answer from the PAM helper "
                      "within %M ms", &job->request->headers_in.user,
                      job->timeout);
        ngx_http_auth_pam_finish(job, NGX_HTTP_SERVICE_UNAVAILABLE);
    }

    ngx_http_auth_pam_helper_lost(h, "killed");
}


/* -------------------------------------------------- the helper's side */


/*
 * Nothing below this line may log, allocate from a pool or otherwise use
 * a structure of nginx: the helper has closed the descriptors those
 * structures point at, and a descriptor number can be given to a file
 * the PAM stack opens.
 */


static ngx_int_t
ngx_http_auth_pam_read_full(int fd, u_char *p, size_t len, ngx_uint_t first)
{
    ssize_t  n;
    size_t   got;

    for (got = 0; got < len; /* void */) {
        n = read(fd, p + got, len - got);

        if (n == -1) {
            if (errno == EINTR) {
                continue;
            }
            return NGX_ERROR;
        }

        if (n == 0) {
            return (first && got == 0) ? NGX_DONE : NGX_ERROR;
        }

        got += n;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_auth_pam_write_full(int fd, u_char *p, size_t len)
{
    ssize_t  n;
    size_t   put;

    for (put = 0; put < len; /* void */) {
        n = write(fd, p + put, len - put);

        if (n == -1) {
            if (errno == EINTR) {
                continue;
            }
            return NGX_ERROR;
        }

        put += n;
    }

    return NGX_OK;
}


static u_char *
ngx_http_auth_pam_get_str(u_char *p, u_char *last, const char **s)
{
    uint32_t  n;

    p = ngx_http_auth_pam_get32(p, last, &n);

    if (p == NULL || (size_t) (last - p) < (size_t) n + 1 || p[n] != '\0') {
        return NULL;
    }

    *s = (const char *) p;

    return p + n + 1;
}


static size_t
ngx_http_auth_pam_encode(u_char *buf, uint32_t type, uint32_t seq,
    ngx_http_auth_pam_result_t *res)
{
    u_char      *p;
    ngx_uint_t   i;

    p = buf + sizeof(uint32_t);

    p = ngx_http_auth_pam_put32(p, type);
    p = ngx_http_auth_pam_put32(p, seq);
    p = ngx_http_auth_pam_put32(p, (uint32_t) res->stage);
    p = ngx_http_auth_pam_put32(p, (uint32_t) res->rc);
    p = ngx_http_auth_pam_put32(p, (uint32_t) res->text_len);
    p = ngx_cpymem(p, res->text, res->text_len);

    if (type == NGX_HTTP_AUTH_PAM_ANSWER) {
        p = ngx_http_auth_pam_put32(p, (uint32_t) res->nmsgs);

        for (i = 0; i < res->nmsgs; i++) {
            p = ngx_http_auth_pam_put32(p, (uint32_t) res->style[i]);
            p = ngx_http_auth_pam_put32(p, (uint32_t) res->msg_len[i]);
            p = ngx_cpymem(p, res->msg[i], res->msg_len[i]);
        }

        p = ngx_http_auth_pam_put32(p, (uint32_t) res->dropped);
    }

    (void) ngx_http_auth_pam_put32(buf,
                                   (uint32_t) (p - buf - sizeof(uint32_t)));

    return p - buf;
}


static void
ngx_http_auth_pam_close_from(int low)
{
#if (NGX_HTTP_AUTH_PAM_HAVE_CLOSEFROM)

    closefrom(low);

#else

    int            fd, max;
    struct rlimit  rlmt;

    max = 65536;

    if (getrlimit(RLIMIT_NOFILE, &rlmt) == 0
        && rlmt.rlim_cur != RLIM_INFINITY && rlmt.rlim_cur < (rlim_t) max)
    {
        max = (int) rlmt.rlim_cur;
    }

    for (fd = low; fd < max; fd++) {
        (void) close(fd);
    }

#endif
}


static void
ngx_http_auth_pam_helper_main(int fd)
{
    int                          s, null;
    u_char                      *frame, *p, *last;
    size_t                       len, n;
    uint32_t                     v, seq, flags;
    sigset_t                     set;
    ngx_int_t                    rc;
    struct sigaction             sa;
    ngx_http_auth_pam_query_t    q;
    ngx_http_auth_pam_result_t   res;
    u_char                       out[NGX_HTTP_AUTH_PAM_IN_MAX];

    /*
     * A session and a process group of its own: the worker kills the
     * group, which takes along what the PAM stack has started in it, and
     * a signal sent to nginx's own group does not reach it.
     */
    (void) setsid();

    /*
     * The worker's handlers would have it act on SIGHUP or SIGQUIT like a
     * worker, and pam_exec and unix_chkpwd wait for children of their own,
     * which needs SIGCHLD as it is in any other program.  The classic
     * signals only: above them the C library and the threads keep theirs.
     */
    ngx_memzero(&sa, sizeof(struct sigaction));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);

    for (s = 1; s < 32; s++) {
        if (s == SIGKILL || s == SIGSTOP) {
            continue;
        }
        (void) sigaction(s, &sa, NULL);
    }

    sigemptyset(&set);
    (void) sigprocmask(SIG_SETMASK, &set, NULL);

    /* the last thing of nginx it uses, while its log is still open */
    ngx_setproctitle("PAM helper");

    /*
     * Its end of the pair on 3, /dev/null on 0 and 1, and on 2 the error
     * log, which nginx has made stderr already.  Everything else the
     * worker had open goes: the listening sockets, the client
     * connections, the event descriptor, the log files.
     */
    if (fd != NGX_HTTP_AUTH_PAM_FD) {
        if (dup2(fd, NGX_HTTP_AUTH_PAM_FD) == -1) {
            _exit(1);
        }
    }

    null = open("/dev/null", O_RDWR);

    if (null == -1 || dup2(null, 0) == -1 || dup2(null, 1) == -1) {
        _exit(1);
    }

    if (fcntl(2, F_GETFD) == -1 && dup2(null, 2) == -1) {
        _exit(1);
    }

    ngx_http_auth_pam_close_from(NGX_HTTP_AUTH_PAM_FD + 1);

    /* a program the stack runs does not get it */
    if (fcntl(NGX_HTTP_AUTH_PAM_FD, F_SETFD, FD_CLOEXEC) == -1) {
        _exit(1);
    }

    ngx_memzero(&res, sizeof(ngx_http_auth_pam_result_t));
    res.rc = (int) getpid();

    n = ngx_http_auth_pam_encode(out, NGX_HTTP_AUTH_PAM_HELLO, 0, &res);

    if (ngx_http_auth_pam_write_full(NGX_HTTP_AUTH_PAM_FD, out, n) != NGX_OK) {
        _exit(1);
    }

    for ( ;; ) {

        rc = ngx_http_auth_pam_read_full(NGX_HTTP_AUTH_PAM_FD, (u_char *) &v,
                                         sizeof(uint32_t), 1);
        if (rc == NGX_DONE) {
            /* the worker has closed its end */
            _exit(0);
        }

        if (rc != NGX_OK) {
            _exit(1);
        }

        len = v;

        if (len < 2 * sizeof(uint32_t) || len > NGX_HTTP_AUTH_PAM_FRAME_MAX) {
            _exit(3);
        }

        frame = malloc(len);
        if (frame == NULL) {
            _exit(4);
        }

        if (ngx_http_auth_pam_read_full(NGX_HTTP_AUTH_PAM_FD, frame, len, 0)
            != NGX_OK)
        {
            ngx_explicit_memzero(frame, len);
            _exit(1);
        }

        last = frame + len;

        ngx_memzero(&q, sizeof(ngx_http_auth_pam_query_t));

        p = ngx_http_auth_pam_get32(frame, last, &seq);
        p = ngx_http_auth_pam_get32(p, last, &flags);
        p = ngx_http_auth_pam_get_str(p, last, &q.service);
        p = ngx_http_auth_pam_get_str(p, last, &q.user);
        p = ngx_http_auth_pam_get_str(p, last, &q.password);
        p = ngx_http_auth_pam_get_str(p, last, &q.rhost);
        p = ngx_http_auth_pam_get_str(p, last, &q.request);
        p = ngx_http_auth_pam_get_str(p, last, &q.host);

        if (p != last) {
            ngx_explicit_memzero(frame, len);
            _exit(3);
        }

        q.set_env = (flags & NGX_HTTP_AUTH_PAM_ENV) ? 1 : 0;

        if (!(flags & NGX_HTTP_AUTH_PAM_HOST)) {
            q.host = NULL;
        }

        res.stage = NGX_HTTP_AUTH_PAM_NOMEM;
        res.rc = 0;
        res.text_len = 0;
        res.log = NULL;
        res.nmsgs = 0;
        res.dropped = 0;

        ngx_http_auth_pam_run(&q, &res);

        ngx_explicit_memzero(frame, len);
        free(frame);

        n = ngx_http_auth_pam_encode(out, NGX_HTTP_AUTH_PAM_ANSWER, seq, &res);

        if (ngx_http_auth_pam_write_full(NGX_HTTP_AUTH_PAM_FD, out, n)
            != NGX_OK)
        {
            _exit(1);
        }
    }
}


/* --------------------------------------------------------------------- */


static ngx_int_t
ngx_http_auth_pam_set_realm(ngx_http_request_t *r, ngx_str_t *realm)
{
    r->headers_out.www_authenticate = ngx_list_push(&r->headers_out.headers);
    if (r->headers_out.www_authenticate == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    r->headers_out.www_authenticate->hash = 1;
#if nginx_version >= 1023000
    r->headers_out.www_authenticate->next = NULL;
#endif
    r->headers_out.www_authenticate->key.len = sizeof("WWW-Authenticate") - 1;
    r->headers_out.www_authenticate->key.data = (u_char *) "WWW-Authenticate";
    r->headers_out.www_authenticate->value = *realm;

    return NGX_HTTP_UNAUTHORIZED;
}

static void *
ngx_http_auth_pam_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_auth_pam_main_conf_t  *amcf;

    amcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_pam_main_conf_t));
    if (amcf == NULL) {
        return NULL;
    }

    amcf->queue = NGX_CONF_UNSET;

    return amcf;
}

static char *
ngx_http_auth_pam_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_auth_pam_main_conf_t  *amcf = conf;

    ngx_conf_init_value(amcf->queue, 32);

    return NGX_CONF_OK;
}

static void *
ngx_http_auth_pam_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_auth_pam_loc_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_pam_loc_conf_t));
    if (conf == NULL) {
        return NGX_CONF_ERROR;
    }

    /* Strings are already NULL, but the flags have to be marked as unset */
    conf->set_pam_env = NGX_CONF_UNSET;
    conf->helper = NGX_CONF_UNSET;
    conf->timeout = NGX_CONF_UNSET_MSEC;

    return conf;
}

static char *
ngx_http_auth_pam_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_auth_pam_loc_conf_t  *prev = parent;
    ngx_http_auth_pam_loc_conf_t  *conf = child;

    ngx_http_auth_pam_main_conf_t  *amcf;

    if (conf->realm.data == NULL) {
        conf->realm = prev->realm;
    }

    if (conf->service_name.data == NULL) {
        conf->service_name = prev->service_name;
    }

    if (conf->service_name.data == NULL) {
        ngx_str_set(&conf->service_name, NGX_PAM_SERVICE_NAME);
    }

    /* By default set_pam_env is off */
    ngx_conf_merge_value(conf->set_pam_env, prev->set_pam_env, 0);

    /* and PAM runs in the worker unless asked otherwise */
    ngx_conf_merge_value(conf->helper, prev->helper, 0);
    ngx_conf_merge_msec_value(conf->timeout, prev->timeout, 10000);

    /* a worker starts its helper only if some location will use it */
    if (conf->helper && conf->realm.len) {
        amcf = ngx_http_conf_get_module_main_conf(cf,
                                                  ngx_http_auth_pam_module);
        amcf->helper = 1;
    }

    return NGX_CONF_OK;
}

static ngx_int_t
ngx_http_auth_pam_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_auth_pam_handler;

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_pam_init_process(ngx_cycle_t *cycle)
{
    ngx_http_auth_pam_helper_t     *h;
    ngx_http_auth_pam_main_conf_t  *amcf;

    /* not the cache manager and loader, which run this as well */
    if (ngx_process != NGX_PROCESS_WORKER
        && ngx_process != NGX_PROCESS_SINGLE)
    {
        return NGX_OK;
    }

    amcf = ngx_http_cycle_get_module_main_conf(cycle,
                                               ngx_http_auth_pam_module);
    if (amcf == NULL || !amcf->helper) {
        return NGX_OK;
    }

    h = &ngx_http_auth_pam_helper_state;

    ngx_http_auth_pam_helper_init(h, amcf->queue, cycle->log);

    /* a helper that cannot be started now is tried again later */
    if (ngx_http_auth_pam_helper_spawn(h, cycle->log) != NGX_OK) {
        h->failures++;
        ngx_http_auth_pam_helper_restart(h);
    }

    return NGX_OK;
}

/*
 * The worker leaves, after a reload, on stop, or when its last request is
 * done.  The helper leaves by itself once the pair is closed and it is
 * done with what it does.  An idle one is given three seconds for that,
 * one still inside PAM one second, and then it is killed together with
 * what its stack started.  SIGTERM would not help in between: it ends the
 * helper by its default action and leaves the children of its stack to
 * init, where they can no longer be found.
 */
static ngx_uint_t
ngx_http_auth_pam_group_gone(ngx_pid_t pid, ngx_msec_t wait)
{
    ngx_msec_t  waited;

    for (waited = 0; waited <= wait; waited += 10) {
        if (kill(-pid, 0) == -1 && ngx_errno == NGX_ESRCH) {
            return 1;
        }
        ngx_msleep(10);
    }

    return 0;
}

static void
ngx_http_auth_pam_exit_process(ngx_cycle_t *cycle)
{
    ngx_pid_t                    pid;
    ngx_uint_t                   busy;
    ngx_queue_t                 *q;
    ngx_http_auth_pam_job_t     *job;
    ngx_http_auth_pam_helper_t  *h;

    h = &ngx_http_auth_pam_helper_state;

    if (!h->initialized) {
        return;
    }

    if (h->busy.timer_set) {
        ngx_del_timer(&h->busy);
    }

    if (h->respawn.timer_set) {
        ngx_del_timer(&h->respawn);
    }

    busy = (h->current != NULL);

    while (!ngx_queue_empty(&h->waiting)) {
        q = ngx_queue_head(&h->waiting);
        ngx_queue_remove(q);
        job = ngx_queue_data(q, ngx_http_auth_pam_job_t, queue);
        if (job->ctx) {
            job->ctx->job = NULL;
        }
        ngx_http_auth_pam_free_job(job);
    }

    h->nwaiting = 0;

    if (h->current) {
        if (h->current->ctx) {
            h->current->ctx->job = NULL;
        }
        ngx_http_auth_pam_free_job(h->current);
        h->current = NULL;
    }

    if (h->connection) {
        ngx_close_connection(h->connection);
        h->connection = NULL;
    }

    pid = h->pid;
    h->pid = -1;
    h->ready = 0;

    if (pid <= 0) {
        return;
    }

    if (ngx_http_auth_pam_group_gone(pid, busy ? NGX_HTTP_AUTH_PAM_GRACE
                                               : NGX_HTTP_AUTH_PAM_IDLE_GRACE))
    {
        ngx_log_error(NGX_LOG_INFO, cycle->log, 0,
                      "PAM helper %P stopped", pid);
        return;
    }

    ngx_http_auth_pam_helper_kill(pid, cycle->log);

    if (ngx_http_auth_pam_group_gone(pid, NGX_HTTP_AUTH_PAM_GRACE)) {
        ngx_log_error(NGX_LOG_WARN, cycle->log, 0,
                      "PAM helper %P stopped by SIGKILL", pid);
        return;
    }

    ngx_log_error(NGX_LOG_ALERT, cycle->log, 0,
                  "PAM helper %P is still there after SIGKILL", pid);
}

static char *
ngx_http_auth_pam(ngx_conf_t *cf, void *post, void *data)
{
    ngx_str_t  *realm = data;

    size_t   len;
    u_char  *basic, *p;

    if (ngx_strcmp(realm->data, "off") == 0) {
        realm->len = 0;
        realm->data = (u_char *) "";

        return NGX_CONF_OK;
    }

    len = sizeof("Basic realm=\"") - 1 + realm->len + 1;

    basic = ngx_palloc(cf->pool, len);
    if (basic == NULL) {
        return NGX_CONF_ERROR;
    }

    p = ngx_cpymem(basic, "Basic realm=\"", sizeof("Basic realm=\"") - 1);
    p = ngx_cpymem(p, realm->data, realm->len);
    *p = '"';

    realm->len = len;
    realm->data = basic;

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_pam_check_timeout(ngx_conf_t *cf, void *post, void *data)
{
    ngx_msec_t  *t = data;

    if (*t == 0) {
        return "must be more than 0";
    }

    return NGX_CONF_OK;
}

/* File: ngx_http_auth_pam_module.c */
