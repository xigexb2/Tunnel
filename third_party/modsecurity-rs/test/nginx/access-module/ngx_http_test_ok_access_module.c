/* For test/nginx/smoke.sh only: an access handler that admits a request
 * whose URI starts with /okfirst/ (NGX_OK), as the handler of an
 * authentication module does. Loaded after the ModSecurity module, its
 * handler runs before that module's, and under "satisfy any" ends the
 * access phase: the request phases of ModSecurity then have to run in the
 * precontent phase. test/nginx/build.sh builds it. */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

static ngx_int_t handler(ngx_http_request_t *r) {
    if (r->uri.len >= 9 && ngx_strncmp(r->uri.data, "/okfirst/", 9) == 0) {
        return NGX_OK;
    }
    return NGX_DECLINED;
}

static ngx_int_t init(ngx_conf_t *cf) {
    ngx_http_core_main_conf_t *cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    ngx_http_handler_pt *h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) { return NGX_ERROR; }
    *h = handler;
    return NGX_OK;
}

static ngx_http_module_t ctx = { NULL, init, NULL, NULL, NULL, NULL, NULL, NULL };

ngx_module_t ngx_http_test_ok_access_module = {
    NGX_MODULE_V1, &ctx, NULL, NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NGX_MODULE_V1_PADDING
};
