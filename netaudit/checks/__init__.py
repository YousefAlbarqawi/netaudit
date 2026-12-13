from . import headers, cookies, jwt, https, cors, redirects, secrets, leaks, storage, console, websockets, forms, content, thirdparty, libraries, dom, injection, surface, meta

# Every check: (id, category, function). A check takes the run dict and
# returns a list of findings. To add one, write the function in a module
# here and add a line to this list.
CHECKS = [
    # headers
    ("headers.missing", "headers", headers.missing_headers),
    ("headers.csp_weak", "headers", headers.weak_csp),
    ("headers.csp_report_only", "headers", headers.csp_report_only),
    ("headers.csp_meta_only", "headers", headers.csp_meta_only),
    ("headers.hsts_weak", "headers", headers.weak_hsts),
    ("headers.xfo_invalid", "headers", headers.invalid_xfo),
    ("headers.xss_protection", "headers", headers.xss_protection),
    ("headers.referrer_unsafe", "headers", headers.unsafe_referrer),
    ("headers.coop_coep_corp", "headers", headers.cross_origin_isolation),
    ("headers.duplicate_conflict", "headers", headers.duplicate_headers),
    ("headers.cache_sensitive", "headers", headers.sensitive_cache),
    ("headers.content_type_missing", "headers", headers.content_type_problems),
    ("headers.nosniff_on_assets", "headers", headers.nosniff_on_assets),
    ("headers.json_as_html", "headers", headers.json_as_html),

    # cookies
    ("cookies.no_secure", "cookies", cookies.no_secure),
    ("cookies.no_httponly", "cookies", cookies.no_httponly),
    ("cookies.samesite_none", "cookies", cookies.samesite_none),
    ("cookies.samesite_missing_session", "cookies", cookies.samesite_missing),
    ("cookies.long_lived_session", "cookies", cookies.long_lived_session),
    ("cookies.broad_domain", "cookies", cookies.broad_domain),
    ("cookies.prefix_misuse", "cookies", cookies.prefix_misuse),
    ("cookies.readable_data", "cookies", cookies.readable_data),
    ("cookies.sensitive_value", "cookies", cookies.sensitive_value),
    ("cookies.set_over_http", "cookies", cookies.set_over_http),
    ("cookies.third_party_tracking", "cookies", cookies.third_party_cookies),
    ("cookies.too_many", "cookies", cookies.too_many),
    ("cookies.session_in_url", "cookies", cookies.session_in_url),

    # jwt
    ("jwt.alg_none", "jwt", jwt.alg_none),
    ("jwt.weak_alg", "jwt", jwt.weak_alg),
    ("jwt.no_exp", "jwt", jwt.no_exp),
    ("jwt.long_exp", "jwt", jwt.long_exp),
    ("jwt.expired_accepted", "jwt", jwt.expired_accepted),
    ("jwt.sensitive_claims", "jwt", jwt.sensitive_claims),
    ("jwt.in_storage", "jwt", jwt.in_storage),
    ("jwt.in_url", "jwt", jwt.in_url),
    ("jwt.kid_jku", "jwt", jwt.kid_jku),

    # https
    ("https.plain_http", "https", https.plain_http),
    ("https.no_http_to_https", "https", https.no_http_to_https),
    ("https.https_to_http_redirect", "https", https.downgrade_redirect),
    ("https.mixed_content", "https", https.mixed_content),
    ("https.form_to_http", "https", https.form_to_http),
    ("https.ws_plain", "https", https.plain_websocket),
    ("https.old_tls", "https", https.old_tls),
    ("https.cert_dates", "https", https.certificate_dates),
    ("https.self_signed", "https", https.self_signed),
    ("https.nav_error_cert", "https", https.navigation_cert_error),
    ("https.hsts_preload_missing", "https", https.hsts_preload),
    ("https.unusual_hosts", "https", https.unusual_hosts),

    # cors
    ("cors.reflected_origin", "cors", cors.reflected_origin),
    ("cors.wildcard_credentials", "cors", cors.wildcard_credentials),
    ("cors.null_origin", "cors", cors.null_origin),
    ("cors.wildcard_sensitive", "cors", cors.wildcard_sensitive),
    ("cors.http_origin_trusted", "cors", cors.http_origin_trusted),
    ("cors.broad_methods_headers", "cors", cors.broad_methods_headers),
    ("cors.vary_missing", "cors", cors.vary_missing),
    ("cors.expose_sensitive", "cors", cors.expose_sensitive),

    # redirects
    ("redirects.open_redirect_param", "redirects", redirects.open_redirect_param),
    ("redirects.open_redirect_observed", "redirects", redirects.open_redirect_observed),
    ("redirects.long_chain", "redirects", redirects.long_chain),
    ("redirects.token_in_redirect", "redirects", redirects.token_in_redirect),

    # secrets
    ("secrets.in_body", "secrets", secrets.in_body),
    ("secrets.in_storage", "secrets", secrets.in_storage),
    ("secrets.in_url", "secrets", secrets.in_url),
    ("secrets.in_request_headers", "secrets", secrets.in_request_headers),
    ("secrets.basic_auth_http", "secrets", secrets.basic_auth_http),
    ("secrets.in_post_data", "secrets", secrets.in_post_data),
    ("secrets.in_websocket", "secrets", secrets.in_websocket),
    ("secrets.in_console", "secrets", secrets.in_console),
    ("secrets.in_referer", "secrets", secrets.in_referer),

    # leaks
    ("leaks.version_header", "leaks", leaks.version_header),
    ("leaks.debug_header", "leaks", leaks.debug_header),
    ("leaks.internal_ip", "leaks", leaks.internal_addresses),
    ("leaks.stack_trace", "leaks", leaks.stack_trace),
    ("leaks.debug_page", "leaks", leaks.debug_page),
    ("leaks.sql_error", "leaks", leaks.sql_error),
    ("leaks.source_map", "leaks", leaks.source_map),
    ("leaks.file_paths", "leaks", leaks.file_paths),
    ("leaks.html_comments", "leaks", leaks.html_comments),
    ("leaks.directory_listing", "leaks", leaks.directory_listing),
    ("leaks.sensitive_files", "leaks", leaks.sensitive_files),
    ("leaks.error_status", "leaks", leaks.error_status),
    ("leaks.verbose_api", "leaks", leaks.verbose_api),
    ("leaks.pii", "leaks", leaks.personal_data),
    ("leaks.robots_paths", "leaks", leaks.robots_paths),

    # storage
    ("storage.sensitive_keys", "storage", storage.sensitive_keys),
    ("storage.pii", "storage", storage.stored_pii),
    ("storage.large_objects", "storage", storage.large_objects),
    ("storage.third_party_origins", "storage", storage.third_party_origins),

    # console
    ("console.errors", "console", console.js_errors),
    ("console.csp_violations", "console", console.csp_violations),
    ("console.cors_errors", "console", console.cors_errors),
    ("console.deprecated_apis", "console", console.deprecated_apis),
    ("console.sensitive_logging", "console", console.sensitive_logging),

    # websockets
    ("websockets.cross_site", "websockets", websockets.cross_site),
    ("websockets.auth_in_url", "websockets", websockets.auth_in_url),
    ("websockets.verbose_errors", "websockets", websockets.verbose_errors),
    ("websockets.inventory", "websockets", websockets.inventory),

    # forms
    ("forms.no_csrf", "forms", forms.no_csrf),
    ("forms.csrf_in_get", "forms", forms.csrf_in_get),
    ("forms.password_get", "forms", forms.password_get),
    ("forms.password_http", "forms", forms.password_http),
    ("forms.post_password_http", "forms", forms.post_password_http),
    ("forms.password_autocomplete", "forms", forms.password_autocomplete),
    ("forms.offsite_action", "forms", forms.offsite_action),
    ("forms.file_upload", "forms", forms.file_upload),
    ("forms.hidden_sensitive", "forms", forms.hidden_sensitive),
    ("forms.login_no_https_hsts", "forms", forms.login_without_hsts),
    ("forms.no_captcha_login", "forms", forms.no_captcha_login),
    ("forms.method_override", "forms", forms.method_override),

    # content
    ("content.charset_missing", "content", content.charset_missing),
    ("content.meta_refresh_offsite", "content", content.meta_refresh_offsite),
    ("content.base_tag", "content", content.base_tag),
    ("content.dangling_markup", "content", content.dangling_markup),
    ("content.autofill_hidden", "content", content.autofill_hidden),
    ("content.default_pages", "content", content.default_pages),
    ("content.admin_panels", "content", content.admin_panels),
    ("content.service_worker", "content", content.service_worker),
    ("content.manifest_cache", "content", content.appcache),

    # thirdparty
    ("thirdparty.no_sri", "thirdparty", thirdparty.no_sri),
    ("thirdparty.dangerous_cdn", "thirdparty", thirdparty.dangerous_cdn),
    ("thirdparty.dead_domain", "thirdparty", thirdparty.dead_domain),
    ("thirdparty.bucket_takeover", "thirdparty", thirdparty.bucket_takeover),
    ("thirdparty.trackers", "thirdparty", thirdparty.trackers),
    ("thirdparty.data_to_third_party", "thirdparty", thirdparty.data_to_third_party),
    ("thirdparty.iframes", "thirdparty", thirdparty.iframes),
    ("thirdparty.inventory", "thirdparty", thirdparty.inventory),

    # libraries
    ("libraries.vulnerable", "libraries", libraries.vulnerable),
    ("libraries.eol", "libraries", libraries.end_of_life),
    ("libraries.inventory", "libraries", libraries.inventory),

    # dom
    ("dom.source_to_sink", "dom", dom.source_to_sink),
    ("dom.postmessage", "dom", dom.postmessage_handlers),
    ("dom.open_redirect_js", "dom", dom.open_redirect_js),
    ("dom.prototype_pollution", "dom", dom.prototype_pollution),
    ("dom.eval_usage", "dom", dom.eval_usage),
    ("dom.storage_sensitive_write", "dom", dom.storage_sensitive_write),
    ("dom.target_blank", "dom", dom.target_blank),
    ("dom.inline_handlers", "dom", dom.inline_handlers),
    ("dom.client_side_auth", "dom", dom.client_side_auth),
    ("dom.debug_flags", "dom", dom.debug_flags),
    ("dom.hidden_endpoints", "dom", dom.hidden_endpoints),

    # injection (all hints for an active tester)
    ("injection.reflected_params", "injection", injection.reflected_params),
    ("injection.sqli_params", "injection", injection.sqli_params),
    ("injection.path_traversal_params", "injection", injection.path_traversal_params),
    ("injection.ssrf_params", "injection", injection.ssrf_params),
    ("injection.command_params", "injection", injection.command_params),
    ("injection.template_markers", "injection", injection.template_markers),
    ("injection.jsonp", "injection", injection.jsonp),
    ("injection.graphql", "injection", injection.graphql),
    ("injection.idor_ids", "injection", injection.idor_ids),
    ("injection.mass_assignment", "injection", injection.mass_assignment),
    ("injection.xml_endpoints", "injection", injection.xml_endpoints),
    ("injection.deserialization", "injection", injection.deserialization),

    # surface (also written out in full as surface.json)
    ("surface.summary", "surface", surface.summary),
    ("surface.unvisited_routes", "surface", surface.unvisited_routes),
    ("surface.state_changing_get", "surface", surface.state_changing_get),
    ("surface.auth_endpoints", "surface", surface.auth_endpoints),
    ("surface.oauth", "surface", surface.oauth),
    ("surface.unauth_api", "surface", surface.unauth_api),
    ("surface.methods", "surface", surface.methods),

    # meta (about the capture itself, not the site)
    ("meta.no_bodies", "meta", meta.no_bodies),
    ("meta.nav_failed", "meta", meta.nav_failed),
    ("meta.session", "meta", meta.logged_in),
    ("meta.failed_requests", "meta", meta.failed_requests),
]
