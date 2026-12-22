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

/* PAM authinfo */
typedef struct {
    ngx_str_t  username;
    ngx_str_t  password;
    ngx_log_t  *log;
} ngx_pam_authinfo;

/* Module configuration struct */
typedef struct {
    ngx_str_t   realm;          /* http basic auth realm */
    ngx_str_t   service_name;   /* pam service name */
    ngx_flag_t  set_pam_env;    /* flag that indicates if we should export
                                   variables to PAM or NOT */
} ngx_http_auth_pam_loc_conf_t;

/* Module handler */
static ngx_int_t ngx_http_auth_pam_handler(ngx_http_request_t *r);

/* Function that authenticates the user -- is the only function that uses PAM */
static ngx_int_t ngx_http_auth_pam_authenticate(ngx_http_request_t *r,
                                                void *conf);

static ngx_int_t ngx_http_auth_pam_passed(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf);
static ngx_int_t ngx_http_auth_pam_remember(ngx_http_request_t *r,
    ngx_http_auth_pam_loc_conf_t *alcf);
static void ngx_http_auth_pam_forget(void *data);

static ngx_int_t ngx_http_auth_pam_set_realm(ngx_http_request_t *r,
                                             ngx_str_t *realm);

static void *ngx_http_auth_pam_create_loc_conf(ngx_conf_t *cf);

static char *ngx_http_auth_pam_merge_loc_conf(ngx_conf_t *cf,
                                              void *parent, void *child);

static ngx_int_t ngx_http_auth_pam_init(ngx_conf_t *cf);

static char *ngx_http_auth_pam(ngx_conf_t *cf, void *post, void *data);

static ngx_conf_post_handler_pt  ngx_http_auth_pam_p = ngx_http_auth_pam;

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

    ngx_null_command
};


static ngx_http_module_t  ngx_http_auth_pam_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_auth_pam_init,                /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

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
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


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
            bzero(response[i].resp, strlen(response[i].resp));
            free(response[i].resp);
            response[i].resp = NULL;
        }
    }
    free(response);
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
    ngx_pam_authinfo  *ainfo;
    struct pam_response  *response;

    ainfo = (ngx_pam_authinfo *) appdata_ptr;
    response = NULL;

    /* parameter sanity checking */
    if (!resp || !msg || !ainfo)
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
            response[i].resp = strdup((const char *)ainfo->username.data);
            break;
        case PAM_PROMPT_ECHO_OFF:
            response[i].resp = strdup((const char *)ainfo->password.data);
            break;
        case PAM_ERROR_MSG:
            ngx_log_error(NGX_LOG_ERR, ainfo->log, 0,
                          "PAM: \'%s\'.", msg[i]->msg);
            break;
        case PAM_TEXT_INFO:
            ngx_log_error(NGX_LOG_INFO, ainfo->log, 0,
                          "PAM: \'%s\'.", msg[i]->msg);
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
    ngx_http_auth_pam_loc_conf_t  *alcf;

    alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_pam_module);

    if (alcf->realm.len == 0) {
        return NGX_DECLINED;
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
 */
static void set_to_pam_env(pam_handle_t *pamh, ngx_http_request_t *r,
                           char *key, char *value)
{
        if (key != NULL && value != NULL) {
                /*
                 * key, '=', value and the terminator.  The size used to be
                 * strlen(key) + strlen(value) + 1, which is one byte short
                 * of what sprintf writes -- a heap overflow of one byte on
                 * every call, whenever auth_pam_set_pam_env is on.
                 */
                size_t size = strlen(key) + 1 + strlen(value) + 1;
                char *key_value_pair = ngx_palloc(r->pool, size);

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

/**
 * enrich pam environment with request parameters
 */
static void add_request_info_to_pam_env(pam_handle_t *pamh,
                                        ngx_http_request_t *r)
{
        char *request_info = ngx_strncpy_s(r->request_line, r->pool);
        char *host_info = NULL;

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
                host_info = ngx_strncpy_s(r->headers_in.host->value, r->pool);
        }

        set_to_pam_env(pamh, r, "REQUEST", request_info);
        set_to_pam_env(pamh, r, "HOST", host_info);
}

static ngx_int_t
ngx_http_auth_pam_authenticate(ngx_http_request_t *r, void *conf)
{
    ngx_int_t   rc;
    ngx_http_auth_pam_loc_conf_t  *alcf;

    ngx_pam_authinfo  ainfo;
    struct pam_conv   conv_info;        /* PAM struct */
    pam_handle_t      *pamh;
    u_char            *service_name;

    alcf = conf;

    size_t   len;
    u_char  *uname_buf, *p;

    /**
     * Get username and password, note that r->headers_in.user contains the
     * string 'user:pass', so we need to copy the username
     **/
    for (len = 0; len < r->headers_in.user.len; len++) {
        if (r->headers_in.user.data[len] == ':') {
            break;
        }
    }
    uname_buf = ngx_palloc(r->pool, len+1);
    if (uname_buf == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    p = ngx_cpymem(uname_buf, r->headers_in.user.data , len);
    *p ='\0';

    ainfo.username.data = uname_buf;
    ainfo.username.len  = len;

    ainfo.password.data = r->headers_in.passwd.data;
    ainfo.password.len  = r->headers_in.passwd.len;

    ainfo.log = r->connection->log;

    conv_info.conv = &ngx_auth_pam_talker;
    conv_info.appdata_ptr = (void *) &ainfo;

    pamh = NULL;

    /* Initialize PAM */
    service_name = alcf->service_name.data;

    if ((rc = pam_start((const char *) service_name,
                        (const char *) ainfo.username.data,
                        &conv_info,
                        &pamh)) != PAM_SUCCESS) {
        ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                      "PAM: Could not start pam service: %s",
                      pam_strerror(pamh, rc));
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* send client IP address to PAM */
    char *client_ip_addr = ngx_strncpy_s(r->connection->addr_text, r->pool);
    if (client_ip_addr == NULL) {
        pam_end(pamh, PAM_SUCCESS);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if ((rc = pam_set_item(pamh, PAM_RHOST, client_ip_addr)) != PAM_SUCCESS) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "PAM: Could not set item PAM_RHOST: %s",
                       pam_strerror(pamh, rc));
        /*
         * Every other way out of this function ends the PAM transaction.
         * This one did not, so a failure here left the handle and the PAM
         * modules it had loaded in the worker for the rest of its life.
         */
        pam_end(pamh, rc);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (alcf->set_pam_env) {
        add_request_info_to_pam_env(pamh, r);
    }

    /* try to authenticate user, log error on failure */
    if ((rc = pam_authenticate(pamh,
                               PAM_DISALLOW_NULL_AUTHTOK)) != PAM_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "PAM: user '%s' - not authenticated: %s",
                      ainfo.username.data, pam_strerror(pamh, rc));
        pam_end(pamh, PAM_SUCCESS);
        return ngx_http_auth_pam_set_realm(r, &alcf->realm);
    }   /* endif authenticate */

    /* check that the account is healthy */
    if ((rc = pam_acct_mgmt(pamh, PAM_DISALLOW_NULL_AUTHTOK)) != PAM_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "PAM: user '%s' - invalid account: %s",
                      ainfo.username.data, pam_strerror(pamh, rc));
        pam_end(pamh, PAM_SUCCESS);
        return ngx_http_auth_pam_set_realm(r, &alcf->realm);
    }

    pam_end(pamh, PAM_SUCCESS);
    return NGX_OK;
}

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
ngx_http_auth_pam_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_auth_pam_loc_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_pam_loc_conf_t));
    if (conf == NULL) {
        return NGX_CONF_ERROR;
    }

    /* Strings are already NULL, but the flags have to be marked as unset */
    conf->set_pam_env = NGX_CONF_UNSET;

    return conf;
}

static char *
ngx_http_auth_pam_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_auth_pam_loc_conf_t  *prev = parent;
    ngx_http_auth_pam_loc_conf_t  *conf = child;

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

/* File: ngx_http_auth_pam_module.c */
