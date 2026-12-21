/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "file.h"
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>

#include "types.h"
#include "fac/types.h"
#include "fac/log.h"
#include "fac/out.h"

static s32 _chr_to_hex(const struct fws_app *app, u8 c);
static void _raw_path_build(const struct fws_app *app, char *path_buf, const char *uri_path,
		const char *web_root, u64 web_root_len);
static s32 _uri_path_build(const struct fws_app *app, struct fws_file *file);
static s32 _path_build(const struct fws_app *app, struct fws_file *file, char *path_buf, s32 dir);

s32 file_parse(const struct fws_app *app, struct fws_file *file, const struct fws_http_req *http_req,
		const char *web_root, u64 web_root_n) {
	char *path_rp = nullptr;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	memset(file, 0, sizeof(struct fws_file));
	memcpy(file->uri_path, http_req->path, http_req->path_n);
	file->uri_path[http_req->path_n] = '\0';
	file->uri_path_n = http_req->path_n;

	u64 web_root_len = strnlen(web_root, web_root_n);
	FAC_OUT(web_root_len == web_root_n, ret, out, server_log_fp, "[err] strnlen(): web_root_len\n");

	char path_buf[4096] = {};
	_raw_path_build(app, path_buf, file->uri_path, web_root, web_root_len);

	s32 code = _uri_path_build(app, file);
	FAC_OUT(code < 0, ret, out, server_log_fp, "[err] _uri_path_build()\n");
	if (code == 301) {
		ret = code;
		goto out;
	}

	code = _path_build(app, file, path_buf, code);
	if (code != 0 && code != 204) {
		ret = code;
		goto out;
	}

	path_rp = realpath(path_buf, nullptr);
	if (!path_rp) {
		FAC_LOG(server_log_fp, "[err] realpath(): %s\n", strerror(errno));
		ret = 404;
		goto out;
	}

	const u64 path_rp_n = strnlen(path_rp, sizeof(file->path));
	FAC_OUT(path_rp_n == sizeof(file->path), ret, out, server_log_fp, "[err] strnlen(): path_rp_n\n");
	memcpy(file->path, path_rp, path_rp_n+1);

	ret = memcmp(file->path, web_root, web_root_len);
	if (ret != 0) {
		ret = 404;
		goto out;
	}

	ret = 0;
out:
	FAC_FREE(path_rp, free, nullptr);
	return ret;
}

s32 file_path_merge(const char *s1, const char *s2, char *buf, u64 buf_cap) {
	s32 ret = -1;
	char *p = buf;
	u64 s1_len = strlen(s1);
	u64 s2_len = strlen(s2);
	u64 max = s1_len + s2_len + 1;
	FAC_OUT(buf_cap < max, ret, out, stderr, "[err] (buf_cap < max), (%lu < %lu)\n", buf_cap, max);
	memcpy(p, s1, s1_len);
	p += s1_len;
	memcpy(p, s2, s2_len);
	p += s2_len;
	*p = '\0';

	ret = 0;
out:
	return ret;
}

static s32 _uri_path_build(const struct fws_app *app, struct fws_file *file) {
	char *p1 = nullptr;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	FAC_OUT(file->uri_path_n == 0, ret, out, server_log_fp, "[err] uri_path_n: 0\n");
	const char last_chr = *(file->uri_path+(file->uri_path_n-1));
	if (last_chr == '/') {
		ret = 1;
		goto out;
	}

	p1 = memrchr(file->uri_path, '/', file->uri_path_n);
	FAC_OUT(!p1, ret, out, server_log_fp, "[err] memrchr(): '/'\n");

	p1++;
	static constexpr char index_str[] = "index";
	ret = memcmp(p1, index_str, sizeof(index_str));
	if (ret == 0) {
		file->uri_path_n -= (sizeof(index_str) - 1);
		file->uri_path[file->uri_path_n] = '\0';
		ret = 301;
		goto out;
	}

	static constexpr char index_html_str[] = "index.html";
	ret = memcmp(p1, index_html_str, sizeof(index_html_str));
	if (ret == 0) {
		file->uri_path_n -= (sizeof(index_html_str) - 1);
		file->uri_path[file->uri_path_n] = '\0';
		ret = 301;
		goto out;
	}

	static constexpr char html_ext_str[] = ".html";
	constexpr u64 html_ext_str_len = sizeof(html_ext_str) - 1;
	s32 size = (s32)file->uri_path_n - (s32)html_ext_str_len;
	if (size <= 0) {
		ret = 0;
		goto out;
	}
	p1 = file->uri_path + file->uri_path_n - html_ext_str_len;
	ret = memcmp(p1, html_ext_str, html_ext_str_len); 
	if (ret == 0) {
		file->uri_path_n -= html_ext_str_len;
		file->uri_path[file->uri_path_n] = '\0';
		ret = 301;
		goto out;
	}

	ret = 0;
out:
	return ret;
}

static s32 _path_build(const struct fws_app *app, struct fws_file *file, char *path_buf, s32 dir) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	char *p = memchr(path_buf, '\0', sizeof(file->path));
	FAC_OUT(!p, ret, out, server_log_fp, "[err] memchr(): '0'\n");

	struct stat file_stat = {};
	if (dir == 1) {
		ret = stat(path_buf, &file_stat);
		if (ret < 0) {
			ret = 404;
			goto out;
		}
		static constexpr char index_html_str[] = "index.html";
		memcpy(p, index_html_str, sizeof(index_html_str));

		ret = stat(path_buf, &file_stat);
		if (ret == 0) file->size = file_stat.st_size;
		if (ret < 0) {
			if (errno == ENOENT) {
				ret = 404;
				goto out;
			}
			FAC_LOG(server_log_fp, "[err] stat(): %s\n", strerror(errno));
			ret = 404;
			goto out;
		}

	} else {
		ret = stat(path_buf, &file_stat);
		if (ret == 0) {
			file->size = file_stat.st_size;
			ret = 0;
			goto out;
		}
		if (ret < 0) {
			static constexpr char html_ext_str[] = ".html";
			memcpy(p, html_ext_str, sizeof(html_ext_str));
			ret = stat(path_buf, &file_stat);
			if (ret == 0) file->size = file_stat.st_size;
			if (ret < 0) {
				if (errno == ENOENT) {
					ret = 404;
					goto out;
				}
				FAC_LOG(server_log_fp, "[err] stat(): %s\n", strerror(errno));
				ret = 404;
				goto out;
			}
		}
	}

	ret = 0;
out:
	return ret;
}

static s32 _chr_to_hex(const struct fws_app *app, u8 c) {
	FILE *server_log_fp = app->server_log_fp;
	(void)server_log_fp;
	/* 0x30 = '0', 0x41 = 'A', 0x61 = 'a' */
	if (c >= 0x30 && c <= 0x39) {
		return c - 0x30;
	} else if (c >= 0x41 && c <= 0x46) {
		/* 0x41 - 0x37 = 0x0A */
		return c - 0x37;
	} else if (c >= 0x61 && c <= 0x66) {
		/* 0x61 - 0x57 = 0x0A */
		return c - 0x57;
	}

	return -1;
}

static void _raw_path_build(const struct fws_app *app, char *path_buf, const char *uri_path,
		const char *web_root, u64 web_root_len) {
	FILE *server_log_fp = app->server_log_fp;
	(void)server_log_fp;
	char *path_buf_p = path_buf;
	memcpy(path_buf_p, web_root, web_root_len);
	path_buf_p += web_root_len;
	*path_buf_p = '/';
	path_buf_p++;
	*path_buf_p = '\0';

	const char *p1 = uri_path;
	char *p2 = path_buf_p;
	while (true) {
		if (*p1 == '\0') {
			*p2 = '\0';
			break;
		} else if (*p1 == '%') {
			if (*(p1+1) == '\0') {
				*p2 = *p1;
				p2++;
				*p2 = '\0';
				break;
			} else if (*(p1+2) == '\0') {
				*p2 = *p1;
				p1++;
				p2++;
				*p2 = *p1;
				p2++;
				*p2 = '\0';
				break;
			}

			const s32 x1_ret = _chr_to_hex(app, (u8)*(p1+1));
			if (x1_ret < 0) {
				*p2 = *p1;
				p1++;
				p2++;
				continue;
			}
			const u8 x1 = (u8)x1_ret;
			const s32 x2_ret = _chr_to_hex(app, (u8)*(p1+2));
			if (x2_ret < 0) {
				*p2 = *p1;
				p1++;
				p2++;
				continue;
			}
			const u8 x2 = (u8)x2_ret;

			u8 hex = (x1 << 4);
			hex |= x2;
			*p2 = (char)hex;
			p2++;
			p1 += 3;

		} else {
			*p2 = *p1;
			p1++;
			p2++;
		}
	}
}
