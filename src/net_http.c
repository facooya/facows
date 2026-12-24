/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "net.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/ssl.h>

#include "types.h"
#include "fac/types.h"
#include "fac/log.h"
#include "fac/out.h"

static s32 _line_parse(const struct fws_app *app, const char *req_buf, struct fws_http_req *http_req);
static s32 _uri_parse(const struct fws_app *app, struct fws_http_req *http_req);
static s32 _header_parse(const struct fws_app *app, const char *req_buf, struct fws_http_req *http_req,
		const char *domain, u64 domain_n);
static void _header_parse__null_replace(const struct fws_app *app, struct fws_http_req *http_req);
//static s32 _err_check(const struct fws_app *app, const struct fws_http_req *http_req);
static s32 _etag_get(const struct fws_app *app, char *dst, const char *src, const char *path);
static s32 _cache_get(const struct fws_app *app, char *dst, const char *src_cache, u64 src_cache_len,
		const char *src_ext);

s32 net_http_req_parse(const struct fws_app *app, char *req_buf, struct fws_http_req *http_req,
		const char *domain, u64 domain_n) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;
	memset(http_req, 0, sizeof(struct fws_http_req));
	ret = _line_parse(app, req_buf, http_req);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] _line_parse()\n");
	ret = _uri_parse(app, http_req);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] _uri_parse()\n");

	constexpr u64 req_max = sizeof(((struct fws_data_ctx*)nullptr)->req_buf);
	for (u64 i=0; i<strnlen(req_buf, req_max); i++) {
		const s32 c = tolower(req_buf[i]);
		req_buf[i] = (char)c;
	}

	ret = _header_parse(app, req_buf, http_req, domain, domain_n);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] _header_parse()\n");

	ret = 0;
out:
	return ret;
}

s32 net_http_res_build(const struct fws_app *app, const struct fws_conf *conf_p,
		const struct fws_http_req *http_req, struct fws_http_res *http_res, const char *path, u64 path_n) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	memset(http_res, 0, sizeof(struct fws_http_res));
	s64 raw_time = time(nullptr);
	FAC_OUT(raw_time == (s64)-1, ret, out, server_log_fp, "[err] time(): %s\n", strerror(errno));
	struct tm *tm = gmtime(&raw_time);
	FAC_OUT(!tm, ret, out, server_log_fp, "[err] gmtime(): %s\n", strerror(errno));
	const u64 time_str_ret = strftime(http_res->date, sizeof(http_res->date),
			"%a, %d %b %Y %H:%M:%S GMT", tm);
	FAC_OUT(time_str_ret == 0, ret, out, server_log_fp, "[err] strftime()\n");

	const s32 etag_ret = _etag_get(app, http_res->etag, http_req->etag, path);
	FAC_OUT(etag_ret < 0, ret, out, server_log_fp, "[err] _etag_get()\n");
	if (etag_ret == 304) {
		http_res->code = 304;
	} else {
		http_res->code = 200;
	}
	http_res->connection = 0;

	const char *p1 = path;
	const char *p2 = nullptr;
	s64 n = (s64)strnlen(p1, path_n);
	FAC_OUT(n == (s64)path_n, ret, out, server_log_fp, "[err] strnlen(): n\n");
	while (true) {
		p2 = memchr(p1, '.', (u64)n);
		if (!p2) break;

		n -= p2 - (p1 + 1);
		if (n < 0) break;
		p1 = p2 + 1;
	}

	char ext_buf[32] = {};
	bool has_find = false;
	const char *p_start = conf_p->mime;
	s64 mime_n = (s64)strnlen(conf_p->mime, sizeof(conf_p->mime));
	FAC_OUT(mime_n == sizeof(conf_p->mime), ret, out, server_log_fp, "[err] strnlen(): mime_n\n");
	while (mime_n > 0) {
		const char *p_ext_start = memchr(p_start, '[', (u64)mime_n);
		FAC_OUT(!p_ext_start, ret, out, server_log_fp, "[err] memchr(): '['\n");
		const s64 mime_len = p_ext_start - p_start;
		FAC_OUT(mime_len < 0 || (u64)mime_len >= sizeof(http_res->content), ret, out, server_log_fp,
				"[err] (mime_len != [0, %lu])\n", sizeof(http_res->content)-1);
		const char *p_ext_end = memchr(p_ext_start, ']', (u64)mime_n-(u64)mime_len);
		FAC_OUT(!p_ext_end, ret, out, server_log_fp, "[err] memchr(): ']'\n");
		s64 ext_n = p_ext_end - p_ext_start;
		FAC_OUT(ext_n < 0, ret, out, server_log_fp, "[err] (ext_n < 0)\n");
		s64 mime_next_off = (p_ext_end + 1) - p_start;
		p_ext_start++; /* skip '[' */

		/* [info]
		*(p_ext_start-1) == '['
		*/
		while (ext_n > 0) {
			p_ext_end = memchr(p_ext_start, ',', (u64)ext_n);
			if (!p_ext_end) {
				p_ext_end = memchr(p_ext_start, ']', (u64)ext_n);
				FAC_OUT(!p_ext_end, ret, out, server_log_fp, "[err] memchr(): ',', ']'\n");
			}
			s64 ext_len = p_ext_end - p_ext_start;
			FAC_OUT(ext_len < 0 || (u64)ext_len >= sizeof(ext_buf), ret, out, server_log_fp,
					"[err] (ext_len != [0, %lu])\n", sizeof(ext_buf));
			memset(ext_buf, '\0', sizeof(ext_buf));
			memcpy(ext_buf, p_ext_start, (u64)ext_len);
			ext_buf[ext_len] = '\0';

			ret = memcmp(p1, ext_buf, (u64)ext_len+1);
			if (ret == 0) {
				memset(http_res->content, '\0', sizeof(http_res->content));
				memcpy(http_res->content, p_start, (u64)mime_len);

				const u64 cache_len = strnlen(conf_p->cache, sizeof(conf_p->cache));
				FAC_OUT(cache_len == sizeof(conf_p->cache), ret, out, server_log_fp,
						"[err] strnlen(): cache_len\n");
				ret = _cache_get(app, http_res->cache, conf_p->cache, cache_len, ext_buf);
				FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] _cache_get()\n");

				has_find = true;
				break;
			}

			p_ext_start += (ext_len + 1); /* skip ',' */
			ext_n -= (ext_len + 1);
			if (*p_ext_start == ']') {
				break;
			}
		}
		if (has_find) break;

		p_start += mime_next_off;
		mime_n -= mime_next_off;
		if (mime_n < 0) break;
	}

	if (!has_find) {
		memset(http_res->content, '\0', sizeof(http_res->content));
		const u64 mime_default_len = strnlen(conf_p->mime_default, sizeof(conf_p->mime_default));
		FAC_OUT(mime_default_len == sizeof(conf_p->mime_default), ret, out, server_log_fp,
				"[err] strnlen(): mime_default_len\n");
		memcpy(http_res->content, conf_p->mime_default, mime_default_len);
	}

	ret = 0;
out:
	return ret;
}

s32 net_http_path_redir(const struct fws_app *app, struct fws_http_req *http_req, const struct fws_conf *conf,
		const struct fws_file *file, struct fws_data_ctx *client_ctx) {
	char *res_buf = nullptr;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	constexpr s32 host_buf_cap = 512;
	char host_buf[host_buf_cap] = {};
	if (conf->https_port == 443) {
		ret = snprintf(host_buf, host_buf_cap, "%s.%s", http_req->subdomain, conf->domain);
	} else {
		ret = snprintf(host_buf, host_buf_cap, "%s.%s:%hu",
				http_req->subdomain, conf->domain, conf->https_port);
	}
	FAC_OUT(ret < 0 || ret >= host_buf_cap, ret, out, server_log_fp,
			"[err] snprintf(): host_buf, (ret != [0, %d])\n", host_buf_cap-1);

	static const char res_301_fmt[] = "HTTP/1.1 301 Moved permanently\r\n"
		"Location: https://%s%s\r\nContent-Length: 0\r\nConnection: keep-alive\r\n"
		"Keep-Alive: timeout=3\r\n\r\n";
	s32 n = snprintf(nullptr, 0, res_301_fmt, host_buf, file->uri_path);
	FAC_OUT(n < 0, ret, out, server_log_fp, "[err] snprintf(): res_301_fmt\n");
	res_buf = calloc((u32)n+1, 1);
	FAC_OUT(!res_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
	ret = snprintf(res_buf, (u32)n+1, res_301_fmt, host_buf, file->uri_path);
	FAC_OUT(ret < 0 || ret >= n+1, ret, out, server_log_fp,
			"[err] snprintf(): res_buf, (ret != [0, %d])\n", n);
	ret = net_443_write(app, client_ctx, res_buf, (u32)n);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_write(): res_buf\n");

	ret = 0;
out:
	FAC_FREE(res_buf, free, nullptr);
	return ret;
}

bool net_http_origin_self_check(const struct fws_app *app, const struct fws_http_req *http_req,
		const struct fws_conf *conf_p) {
	FILE *server_log_fp = app->server_log_fp;
	u64 domain_len = strnlen(conf_p->domain, sizeof(conf_p->domain));
	if (domain_len == sizeof(conf_p->domain)) {
		FAC_LOG(server_log_fp, "[err] strnlen(): domain_len\n");
		return false;
	}
	const char *p_scan = memmem(http_req->origin, sizeof(http_req->origin), conf_p->domain, domain_len);
	if (!p_scan) return false;
	if (*(p_scan-1) != '.' && *(p_scan-1) != '/') return false;
	if (*(p_scan+domain_len) != ':' && *(p_scan+domain_len) != '\0') return false;
	return true;
}

static s32 _line_parse(const struct fws_app *app, const char *req_buf, struct fws_http_req *http_req) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	const char *p1 = req_buf;
	const char *p2 = memchr(p1, ' ', sizeof(http_req->method));
	FAC_OUT(!p2, ret, out, server_log_fp, "[err] memchr(): method, ' '\n");
	s64 n = p2 - p1;
	FAC_OUT(n < 0 || (u64)n >= sizeof(http_req->method), ret, out, server_log_fp,
			"[err] method, (n != [0, %lu])\n", sizeof(http_req->method)-1);
	memcpy(http_req->method, p1, (u64)n);
	http_req->method[n] = '\0';

	p1 += n + 1;
	p2 = memchr(p1, ' ', sizeof(http_req->uri));
	FAC_OUT(!p2, ret, out, server_log_fp, "[err] memchr(): uri, ' '\n");
	n = p2 - p1;
	FAC_OUT(n < 0 || (u64)n >= sizeof(http_req->uri), ret, out, server_log_fp,
			"[err] uri, (n != [0, %lu])\n", sizeof(http_req->uri)-1);
	memcpy(http_req->uri, p1, (u64)n);
	http_req->uri[n] = '\0';

	p1 += n + 1;
	p2 = memchr(p1, '\r', sizeof(http_req->version));
	FAC_OUT(!p2, ret, out, server_log_fp, "[err] memchr(): version, '\\r'\n");
	n = p2 - p1;
	FAC_OUT(n < 0 || (u64)n >= sizeof(http_req->version), ret, out, server_log_fp,
			"[err] version, (n != [0, %lu])\n", sizeof(http_req->version));
	memcpy(http_req->version, p1, (u64)n);
	http_req->version[n] = '\0';

	ret = 0;
out:
	return ret;
}

static s32 _uri_parse(const struct fws_app *app, struct fws_http_req *http_req) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	char *p1 = http_req->uri;
	char *p2 = nullptr;
	u64 uri_len = strnlen(http_req->uri, sizeof(http_req->uri));
	FAC_OUT(uri_len == sizeof(http_req->uri), ret, out, server_log_fp, "[err] strnlen(): uri_len\n");

	http_req->path = p1;
	p2 = memchr(http_req->uri, '?', uri_len);
	if (!p2) {
		http_req->path_n = uri_len;
	} else {
		s64 path_n = p2 - p1;
		FAC_OUT(path_n < 0, ret, out, server_log_fp, "[err] (path_n < 0)\n");
		http_req->path_n = (u64)path_n;
		http_req->query = p2 + 1;
		s64 query_n = (s64)uri_len - (s64)(http_req->path_n + 1);
		FAC_OUT(query_n < 0, ret, out, server_log_fp, "[err] (query_n < 0)\n");
		http_req->query_n = (u64)query_n;
	}

	ret = 0;
out:
	return ret;
}

static s32 _header_parse(const struct fws_app *app, const char *req_buf, struct fws_http_req *http_req,
		const char *domain, u64 domain_n) {
	enum fws_req_key {FWS_REQ_HOST, FWS_REQ_UA, FWS_REQ_AL, FWS_REQ_ORIGIN, FWS_REQ_ETAG};
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	constexpr u64 req_value_max = 1024;
	const char *p1 = req_buf;
	const char *p2 = memchr(p1, '\r', req_value_max);
	FAC_OUT(!p2 || *(p2+1) != '\n', ret, out, server_log_fp, "[err] memchr(): '\\r'\n");
	p1 = p2 + 2;

	s64 n = 0;
	while (true) {
		ret = memcmp(p1, "\r\n", sizeof("\r\n")-1);
		if (ret == 0) break;

		constexpr u64 req_key_max = 64;
		p2 = memchr(p1, ':', req_key_max);
		FAC_OUT(!p2, ret, out, server_log_fp, "[err] memchr(): ':'\n");

		static const char *const keyword[] = {
			"host", "user-agent", "accept-language", "origin", "if-none-match"};
		for (u64 i=0; i<sizeof(keyword)/sizeof(keyword[0]); i++) {
			const u64 keyword_len = strlen(keyword[i]);
			ret = memcmp(p1, keyword[i], keyword_len);
			if (ret != 0) continue;
			p1 = p2 + 1;
			p2 = memchr(p1, '\r', req_value_max);
			FAC_OUT(!p2, ret, out, server_log_fp, "[err] memchr(): \"\\r\\n\"\n");
			while (*p1 == ' ') p1++;
			n = p2 - p1;

			/* p2: value start */
			/* n: value size */
			switch (i) {
				case FWS_REQ_HOST:
					if (http_req->subdomain[0] != '\0') break;

					const u64 domain_len = strnlen(domain, domain_n);
					FAC_OUT(domain_len == domain_n, ret, out, server_log_fp,
							"[err] strnlen(): domain_len\n");
					ret = memcmp(p1, domain, domain_len+1);
					if (ret == 0) {
						memcpy(http_req->subdomain, "www", sizeof("www"));
					} else {
						p2 = p1;
						for (u64 j=0; j<sizeof(http_req->subdomain); j++) {
							if (p2[j] == '.') {
								p2 += j;
								break;
							}
						}
						n = p2 - p1;
						memcpy(http_req->subdomain, p1, (u64)n);
						http_req->subdomain[n] = '\0';
					}
					break;

				case FWS_REQ_UA:
					static const char *const os_type[] = {
						"android", "windows", "iphone", "ipad", "macintoch", "linux"};
					static const char *const browser_type[] = {
						"fxios", "crios", "firefox", "edg", "chrome", "safari"};
					FAC_OUT(http_req->os[0] != '\0' || http_req->browser[0] != '\0', ret, out, server_log_fp,
							"[err] (os[0] != '\\0' || browser[0] != '\\0')\n");
					if (http_req->os[0] != '\0' || http_req->browser[0] != '\0') break;

					const u64 os_max = sizeof(((struct fws_http_req*)nullptr)->os);
					const char *p3 = nullptr;
					const char *p4 = nullptr;
					bool is_found = false;
					for (u64 j=0; j<sizeof(os_type)/sizeof(os_type[0]); j++) {
						p3 = p1;
						while (true) {
							s64 os_pn = p2 - p3 + 1;
							FAC_OUT(os_pn < 0, ret, out, server_log_fp, "[err] (os_pn < 0)\n");
							p4 = memchr(p3, os_type[j][0], (u64)os_pn);
							if (!p4) break;
							u64 os_len = strnlen(os_type[j], os_max);
							FAC_OUT(os_len == os_max, ret, out, server_log_fp, "[err] strnlen(): os_len\n");
							ret = memcmp(p4, os_type[j], os_len);
							if (ret == 0) {
								memcpy(http_req->os, os_type[j], os_len);
								http_req->os[os_len] = '\0';
								is_found = true;
								break;
							} else {
								p3 = p4 + 1;
							}
						}
						if (is_found) break;
					}
					if (!is_found) memcpy(http_req->os, "-", sizeof("-"));

					const u64 browser_max = sizeof(((struct fws_http_req *) nullptr)->browser);
					is_found = false;
					for (u64 j=0; j<sizeof(browser_type)/sizeof(browser_type[0]); j++) {
						p3 = p1;
						while (true) {
							s64 browser_pn = p2 - (p3 + 1);
							FAC_OUT(browser_pn < 0, ret, out, server_log_fp, "[err] (browser_pn < 0)\n");
							p4 = memchr(p3, browser_type[j][0], (u64)browser_pn);
							if (!p4) break;
							u64 browser_len = strnlen(browser_type[j], browser_max);
							FAC_OUT(browser_len == browser_max, ret, out, server_log_fp,
									"[err] strnlen(): browser_len\n");
							ret = memcmp(p4, browser_type[j], browser_len);
							if (ret == 0) {
								memcpy(http_req->browser, browser_type[j], browser_len);
								http_req->browser[browser_len] = '\0';
								is_found = true;
								break;
							} else {
								p3 = p4 + 1;
							}
						}
						if (is_found) break;
					}
					if (!is_found) memcpy(http_req->browser, "-", sizeof("-"));
					break;

				case FWS_REQ_AL:
					if (http_req->lang[0] != '\0') break;

					p2 = p1;
					while (true) {
						if (*p2 == ',' || *p2 == ';' || *p2 == '\n') break;
						p2++;
					}
					n = p2 - p1;
					FAC_OUT(n < 0, ret, out, server_log_fp, "[err] (n < 0)\n");
					memcpy(http_req->lang, p1, (u64)n);
					http_req->lang[n] = '\0';
					break;

				case FWS_REQ_ORIGIN:
					memcpy(http_req->origin, p1, (u64)n);
					http_req->origin[n] = '\0';
					break;

				case FWS_REQ_ETAG:
					constexpr u64 etag_max = sizeof(((struct fws_http_req*)nullptr)->etag);
					const char *p_etag_start = p1;
					if (*p_etag_start == '"') {
						p_etag_start++;
					} else {
						FAC_LOG(server_log_fp, "[err] (*p_etag_start != '\"')\n");
						break;
					}
					const char *p_etag_end = memchr(p_etag_start, '"', (u64)(n-1));
					if (!p_etag_end) {
						FAC_LOG(server_log_fp, "[err] memchr(): '\"'\n");
						break;
					}
					const s64 etag_len = p_etag_end - p_etag_start;
					if (etag_len < 0 || (u64)etag_len >= etag_max) {
						FAC_LOG(server_log_fp, "[err] (etag_len != [0, %lu])\n", etag_max-1);
						break;
					}
					memcpy(http_req->etag, p_etag_start, (u64)etag_len);
					http_req->etag[etag_len] = '\0';
					break;

				default:
					break;
			}
			break;
		}

		p2 = memchr(p1, '\r', req_value_max);
		FAC_OUT(!p2 || *(p2+1) != '\n', ret, out, server_log_fp, "[err] memchr(): \"\\r\\n\"\n");
		p1 = p2 + 2;
	}

	_header_parse__null_replace(app, http_req);

	ret = 0;
out:
	return ret;
}

static void _header_parse__null_replace(const struct fws_app *app, struct fws_http_req *http_req) {
	FILE *server_log_fp = app->server_log_fp;
	(void)server_log_fp;
	if (http_req->lang[0] == '\0') {
		http_req->lang[0] = '-';
		http_req->lang[1] = '\0';
	}
	if (http_req->os[0] == '\0') {
		http_req->os[0] = '-';
		http_req->os[1] = '\0';
	}
	if (http_req->browser[0] == '\0') {
		http_req->browser[0] = '-';
		http_req->browser[1] = '\0';
	}
	if (http_req->subdomain[0] == '\0') {
		http_req->subdomain[0] = '-';
		http_req->subdomain[1] = '\0';
	}
}

/*static s32 _err_check(const struct fws_app *app, const struct fws_http_req *http_req) {
	FILE *server_log_fp = app->server_log_fp;
	if (memcmp(http_req->method, "GET", strnlen(http_req->method, sizeof(http_req->method))) != 0) {
		// attack_log
		return 1; // 405 Method Not Allowed
	}

	if (memcmp(http_req->version, "HTTP/1.1", strnlen(http_req->version, sizeof(http_req->version))) != 0) {
		// warn_log
		return 1;
	}

	if (http_req->subdomain[0] == '\0') {
		return 1; // 400 bad
	}
	return 0;
}*/

static s32 _etag_get(const struct fws_app *app, char *dst, const char *src, const char *path) {
	s32 etag_fd = -1;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	constexpr u64 etag_n = sizeof(((struct fws_http_res*)nullptr)->etag);
	const u64 etag_len = strnlen(src, etag_n);
	FAC_OUT(etag_len == etag_n, ret, out, server_log_fp, "[err] strnlen(): etag_len\n");
	etag_fd = open(path, O_RDONLY);
	FAC_OUT(etag_fd < 0, ret, out, server_log_fp, "[err] open(): %s\n", strerror(errno));

	struct stat etag_stat = {};
	ret = fstat(etag_fd, &etag_stat);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] fstat(): %s\n", strerror(errno));
	ret = snprintf(dst, etag_n, "%lu_%lu", etag_stat.st_mtime, etag_stat.st_size);
	FAC_OUT(ret < 0 || (u64)ret >= etag_n, ret, out, server_log_fp,
			"[err] snprintf(): dst, (ret != [0, %lu])\n", etag_n-1);

	ret = memcmp(dst, src, etag_len+1);
	if (ret == 0) {
		ret = 304;
		goto out;
	}

	ret = 0;
out:
	FAC_FREE(etag_fd, close, -1);
	return ret;
}

static s32 _cache_get(const struct fws_app *app, char *dst, const char *src_cache, u64 src_cache_len,
		const char *src_ext) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	s32 cache_cnt = 0;
	u32 cache_acc = 0;
	s32 cache_rem = (s32)src_cache_len;
	const char *p1 = src_cache;
	/* Get cache_cnt */
	while (true) {
		const char *p2 = memchr(p1, '[', (u32)cache_rem);
		if (!p2) break;
		const s64 cache_n = p2 - p1;
		FAC_OUT(cache_n < 0, ret, out, server_log_fp, "[err] (cache_n < 0)\n");
		cache_cnt++;
		cache_acc += (u32)(cache_n + 1);
		cache_rem -= (s32)(cache_n - 1);
		if (cache_rem <= 0) break;
		p1 = p2 + 1;
	}

	constexpr u64 cache_max = sizeof(((struct fws_http_res*)nullptr)->cache);
	char cache_buf[cache_max] = {};
	bool is_found = false;
	const char *p_start = src_cache;
	cache_acc = 0;
	cache_rem = (s32)src_cache_len;
	while (cache_cnt > 0) {
		const char *p_end = memchr(p_start, '[', (u32)cache_rem);
		FAC_OUT(!p_end, ret, out, server_log_fp, "[err] memchr(): '['\n");
		s64 cache_len = p_end - p_start;
		FAC_OUT(cache_len < 0, ret, out, server_log_fp, "[err] (cache_len < 0)\n");
		memcpy(cache_buf, p_start, (u64)cache_len);
		cache_buf[cache_len] = '\0';
		p_start = p_end + 1;
		cache_acc += (u32)(cache_len + 1);
		cache_rem -= (s32)(cache_len - 1);
		FAC_OUT(cache_rem < 0, ret, out, server_log_fp, "[err] (cache_rem < 0)\n");

		p_end = memchr(p_start, ']', (u32)cache_rem);
		FAC_OUT(!p_end, ret, out, server_log_fp, "[err] memchr(): ']'\n");

		s64 arr_len = p_end - p_start;
		FAC_OUT(arr_len < 0, ret, out, server_log_fp, "[err] (arr_len < 0)\n");
		arr_len++;
		const char *p_arr_start = p_start;
		s32 arr_acc = 0;
		s32 arr_rem = (s32)arr_len;
		while (true) {
			const char *p_arr_end = memchr(p_arr_start, ',', (u32)arr_rem);
			if (!p_arr_end) {
				p_arr_end = memchr(p_arr_start, ']', (u32)arr_rem);
				if (!p_arr_end) break;
			}
			s64 ext_len = p_arr_end - p_arr_start;
			FAC_OUT(ext_len < 0, ret, out, server_log_fp, "[err] (ext_len < 0)\n");
			char ext_buf[32] = {};
			memcpy(ext_buf, p_arr_start, (u64)ext_len);
			ext_buf[ext_len] = '\0';

			ret = memcmp(ext_buf, src_ext, (u64)(ext_len+1));
			if (ret == 0) {
				is_found = true;
				break;
			}

			p_arr_start = p_arr_end + 1;
			arr_acc += (s32)(ext_len + 1);
			arr_rem -= (s32)(ext_len - 1);
			if (arr_rem <= 0) break;
		}
		if (is_found) {
			memcpy(dst, cache_buf, (u64)cache_len);
			dst[cache_len] = '\0';
			break;
		}

		s64 cache_arr_len = p_end - p_start;
		p_start = p_end + 1;
		cache_acc += (u32)cache_arr_len + 1;
		cache_cnt--;
	}
	if (!is_found) {
		static constexpr char no_cache_str[] = "no-cache";
		constexpr u64 no_cache_len = sizeof(no_cache_str)-1;
		memcpy(dst, no_cache_str, no_cache_len);
		dst[no_cache_len] = '\0';
	}

	ret = 0;
out:
	return ret;
}
