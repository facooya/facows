/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "net.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "types.h"
#include "fac/types.h"
#include "fac/out.h"

s32 net_443_init(const struct fws_app *app, u8 **ssl_ctx_opq, const struct fws_conf *conf) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;
	SSL_CTX **ssl_ctx = (SSL_CTX **) ssl_ctx_opq;
	const SSL_METHOD *const ssl_method = TLS_server_method();
	ERR_clear_error();
	*ssl_ctx = SSL_CTX_new(ssl_method);
	if (!*ssl_ctx) {
		ERR_print_errors_fp(stderr);
		FAC_OUT(true, ret, out, server_log_fp, "[err] SSL_CTX_new()\n");
	}
	ERR_clear_error();
	ret = SSL_CTX_use_certificate_chain_file(*ssl_ctx, conf->ssl_cert);
	if (ret != 1) {
		ERR_print_errors_fp(stderr);
		FAC_OUT(true, ret, out, server_log_fp, "[err] SSL_CTX_use_certificate_chain_file()\n");
	}
	ERR_clear_error();
	ret = SSL_CTX_use_PrivateKey_file(*ssl_ctx, conf->ssl_key, SSL_FILETYPE_PEM);
	if (ret != 1) {
		ERR_print_errors_fp(stderr);
		FAC_OUT(true, ret, out, server_log_fp, "[err] SSL_CTX_use_PrivateKey_file()\n");
	}

	SSL_CTX_set_session_cache_mode(*ssl_ctx, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_options(*ssl_ctx, SSL_OP_ENABLE_KTLS);

	ret = 0;
out:
	return ret;
}

s32 net_443_read(const struct fws_app *app, struct fws_data_ctx *client_ctx) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	constexpr u64 buf_n = sizeof(((struct fws_data_ctx*)nullptr)->req_buf);
	s32 err_code = 0;
	SSL *ssl = (SSL *) client_ctx->ssl_opq_p;
	struct epoll_event ctl = {};
	u64 acc_read_n = 0;
	if (client_ctx->acc_read_n != 0) acc_read_n = client_ctx->acc_read_n;
	while (true) {
		const s32 read_n = (s32)(buf_n - acc_read_n) - 1;
		FAC_OUT(read_n < 0, ret, out, server_log_fp, "[err] (read_n < 0)\n");

		ERR_clear_error();
		const s32 read_ret = SSL_read(ssl, client_ctx->req_buf+acc_read_n, read_n);
		if (read_ret <= 0) {
			err_code = SSL_get_error(ssl, read_ret);
			if (err_code == SSL_ERROR_WANT_READ) {
				client_ctx->event = EPOLLIN;
				ctl.events = EPOLLIN;
				ctl.data.ptr = (void *) client_ctx;
				ret = epoll_ctl(client_ctx->epfd, EPOLL_CTL_MOD, client_ctx->fd, &ctl);
				FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
				client_ctx->acc_read_n = acc_read_n;
				ret = 0;
				goto out;
			} else if (err_code == SSL_ERROR_WANT_WRITE) {
				client_ctx->event = EPOLLOUT;
				ctl.events = EPOLLOUT;
				ctl.data.ptr = (void *) client_ctx;
				ret = epoll_ctl(client_ctx->epfd, EPOLL_CTL_MOD, client_ctx->fd, &ctl);
				FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
				client_ctx->acc_read_n = acc_read_n;
				ret = 0;
				goto out;

			} else if (err_code == SSL_ERROR_ZERO_RETURN) {
				/* TODO */
				ret = -2;
				goto out;
			} else if (err_code == SSL_ERROR_SYSCALL) {
				ret = -1;
				goto out;
			} else if (err_code == SSL_ERROR_SSL) {
				ret = -1;
				goto out;
			}
			ret = -1;
			goto out;
		}

		acc_read_n += (u32)read_ret;
		if (acc_read_n >= buf_n-1) {
			ret = -431;
			goto out;
		}

		char *end_ret = memmem(client_ctx->req_buf, acc_read_n, "\r\n\r\n", sizeof("\r\n\r\n")-1);
		if (end_ret) {
			client_ctx->req_buf[acc_read_n] = '\0';
			client_ctx->acc_read_n = 0;
			ret = 1;
			goto out;
		}
	}

	ret = 0;
out:
	if (err_code != SSL_ERROR_WANT_WRITE && client_ctx->event != EPOLLIN) {
		client_ctx->event = EPOLLIN;
		ctl.events = EPOLLIN;
		ctl.data.ptr = (void *) client_ctx;
		epoll_ctl(client_ctx->epfd, EPOLL_CTL_MOD, client_ctx->fd, &ctl);
	}
	if (ret < 0) client_ctx->acc_read_n = 0;
	return ret;
}

s32 net_443_write(const struct fws_app *app, struct fws_data_ctx *client_ctx, char *src_buf, u64 buf_size) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	s32 err_code = 0;
	struct epoll_event ctl = {};
	SSL *ssl = (SSL *) client_ctx->ssl_opq_p;
	ERR_clear_error();
	const s32 write_ret = SSL_write(ssl, src_buf, (s32)buf_size);
	if (write_ret > 0) {
		ret = 1;
		goto out;

	} else if (write_ret <= 0) {
		/* TODO: log */
		err_code = SSL_get_error(ssl, ret);
		if (err_code == SSL_ERROR_WANT_WRITE) {
			client_ctx->event = EPOLLOUT;
			ctl.events = EPOLLOUT;
			ctl.data.ptr = (void *) client_ctx;
			ret = epoll_ctl(client_ctx->epfd, EPOLL_CTL_MOD, client_ctx->fd, &ctl);
			FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
			ret = 0;
			goto out;
		} else if (err_code == SSL_ERROR_WANT_READ) {
			client_ctx->event = EPOLLIN;
			ctl.events = EPOLLIN;
			ctl.data.ptr = (void *) client_ctx;
			ret = epoll_ctl(client_ctx->epfd, EPOLL_CTL_MOD, client_ctx->fd, &ctl);
			FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
			ret = 0;
			goto out;

		} else if (err_code == SSL_ERROR_SYSCALL) {
			/* TODO */
			ret = -1;
			goto out;
		} else if (err_code == SSL_ERROR_ZERO_RETURN) {
			ret = -1;
			goto out;
		} else if (err_code == SSL_ERROR_SSL) {
			ret = -1;
			goto out;
		}
		ret = -1;
		goto out;
	}

	ret = 0;
out:
	if (err_code != SSL_ERROR_WANT_WRITE && client_ctx->event != EPOLLIN) {
		client_ctx->event = EPOLLIN;
		ctl.events = EPOLLIN;
		ctl.data.ptr = (void *) client_ctx;
		epoll_ctl(client_ctx->epfd, EPOLL_CTL_MOD, client_ctx->fd, &ctl);
	}
	return ret;
}

s32 net_443_file_write(const struct fws_app *app, struct fws_data_ctx *client_ctx, const char *path) {
	s32 fd = -1;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	fd = open(path, O_RDONLY);
	FAC_OUT(fd < 0, ret, out, server_log_fp, "[err] open(): %s\n", strerror(errno));
	s64 read_size = 0;
	s64 read_acc_size = 0;
	if (client_ctx->file_len > 0) read_acc_size = client_ctx->file_len;
	const s64 lseek_ret = lseek(fd, read_acc_size, SEEK_SET);
	FAC_OUT(lseek_ret < 0, ret, out, server_log_fp, "[err] lseek(): %s\n", strerror(errno));
	while (true) {
		read_size = read(fd, client_ctx->file_buf, 4096);
		if (read_size <= 0) break;
		ret = net_443_write(app, client_ctx, client_ctx->file_buf, (u64)read_size);
		if (ret == 0) {
			client_ctx->file_len = read_acc_size;
			ret = 1;
			goto out;
		} else if (ret < 0) {
			client_ctx->file_len = 0;
			FAC_OUT(true, ret, out, server_log_fp, "[err] net_443_write()\n");
		}
		read_acc_size += read_size;
	}

	client_ctx->file_len = 0;
	ret = 0;
out:
	FAC_FREE(fd, close, -1);
	return ret;
}

s32 net_443_res_write(const struct fws_app *app, struct fws_data_ctx *client_ctx,
		struct fws_http_res *http_res, s64 file_size, const struct fws_http_req *http_req) {
	enum fws_code {FWS_CODE_200, FWS_CODE_304};
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	/* Status */
	constexpr char html_str[] = "text/html";
	const s32 html_cmp_ret = memcmp(http_res->content, html_str, sizeof(html_str));
	constexpr u64 etag_n = sizeof(((struct fws_http_res*)nullptr)->etag);
	const s32 etag_cmp_ret = memcmp(http_res->etag, http_req->etag, etag_n);
	s32 status_code = FWS_CODE_200;
	if (etag_cmp_ret == 0 && html_cmp_ret != 0) {
		status_code = FWS_CODE_304;
	}
	static constexpr char res_status_fmt[] = "HTTP/1.1 %d %s\r\n";
	static const struct fws_code_msg code_msg[] = {
		[FWS_CODE_200] = {.code = 200, .msg = "OK"}, /* default */
		[FWS_CODE_304] = {.code = 304, .msg = "Not Modified"}
	};

	constexpr u64 res_buf_cap = 8192;
	char res_buf[res_buf_cap] = {};
	char *res_buf_p = res_buf;
	const s32 res_status_len = snprintf(res_buf_p, res_buf_cap, res_status_fmt,
			code_msg[status_code].code, code_msg[status_code].msg);
	FAC_OUT(res_status_len < 0 || res_status_len >= (s32)res_buf_cap, ret, out, server_log_fp,
			"[err] snprintf(): res_status_len\n");
	res_buf_p += res_status_len;

	/* Server and Connection */
	static constexpr char res_server_str[] = "Server: Facooya-Web-Server\r\n";
	static constexpr char res_connection_str[] = "Connection: keep-alive\r\nKeep-Alive: timeout=3\r\n";
	const s32 res_str_len = snprintf(res_buf_p, res_buf_cap, "%s%s", res_server_str,
			res_connection_str);
	FAC_OUT(res_str_len < 0 || res_str_len >= (s32)res_buf_cap, ret, out, server_log_fp,
			"[err] snprintf(): res_str_len\n");
	res_buf_p += res_str_len;

	/* Date */
	static constexpr char res_date_fmt[] = "Date: %s\r\n";
	const s32 res_date_len = snprintf(res_buf_p, res_buf_cap, res_date_fmt, http_res->date);
	FAC_OUT(res_date_len < 0 || res_date_len >= (s32)res_buf_cap, ret, out, server_log_fp,
			"[err] snprintf(): res_data_len\n");
	res_buf_p += res_date_len;

	/* Cache */
	static constexpr char res_cache_fmt[] = "Cache-Control: %s\r\nETag: \"%s\"\r\n";
	const s32 res_cache_len = snprintf(res_buf_p, res_buf_cap, res_cache_fmt,
			http_res->cache, http_res->etag);
	FAC_OUT(res_cache_len < 0 || res_cache_len >= (s32)res_buf_cap, ret, out, server_log_fp,
			"[err] snprintf(): res_cache_len\n");
	res_buf_p += res_cache_len;

	/* Content */
	if (status_code == FWS_CODE_200) {
		static constexpr char res_content_fmt[] = "Content-Type: %s\r\nContent-Length: %lu\r\n";
		const s32 res_content_len = snprintf(res_buf_p, res_buf_cap, res_content_fmt,
				http_res->content, file_size);
		FAC_OUT(res_content_len < 0 || res_content_len >= (s32)res_buf_cap, ret, out, server_log_fp,
				"[err] snprintf(): res_content_len\n");
		res_buf_p += res_content_len;
	}

	/* HSTS */
	if (http_res->hsts_max_age != 0) {
		static constexpr char res_hsts_fmt[] = "Strict-Transport-Security: max-age=%u;\r\n";
		const s32 res_hsts_len = snprintf(res_buf_p, res_buf_cap, res_hsts_fmt, http_res->hsts_max_age);
		FAC_OUT(res_hsts_len < 0 || res_hsts_len >= (s32)res_buf_cap, ret, out, server_log_fp,
				"[err] snprintf(): res_hsts_len\n");
		res_buf_p += res_hsts_len;
	}

	/* ACAO */
	if (http_res->is_origin_self) {
		static constexpr char res_acao_fmt[] = "Access-Control-Allow-Origin: %s\r\n";
		const s32 res_acao_len = snprintf(res_buf_p, res_buf_cap, res_acao_fmt, http_req->origin);
		FAC_OUT(res_acao_len < 0 || res_acao_len >= (s32)res_buf_cap, ret, out, server_log_fp,
				"[err] snprintf(): res_acao_len\n");
		res_buf_p += res_acao_len;
	}

	/* Finally */
	static constexpr char res_last_str[] = "\r\n";
	memcpy(res_buf_p, res_last_str, sizeof(res_last_str)-1);
	res_buf_p += sizeof(res_last_str)-1;
	res_buf_p = '\0';

	const u64 res_len = strnlen(res_buf, res_buf_cap);
	FAC_OUT(res_len == res_buf_cap, ret, out, server_log_fp, "[err] strnlen(): res_len\n");

	ret = net_443_write(app, client_ctx, res_buf, res_len);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_write()\n");

	ret = 0;
out:
	return ret;
}

s32 net_443_err_write(const struct fws_app *app, struct fws_data_ctx *client_ctx, s32 code) {
	char *html_fmt = nullptr;
	char *html_buf = nullptr;
	char *res_buf = nullptr;
	s32 html_fd = -1;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	static const char err_page_path[] = "/usr/share/facows/error_page.html";
	html_fd = open(err_page_path, O_RDONLY);
	FAC_OUT(html_fd < 0, ret, out, server_log_fp, "[err] open(): %s\n", strerror(errno));
	struct stat html_stat = {};
	ret = fstat(html_fd, &html_stat);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] fstat(): %s\n", strerror(errno));
	html_fmt = calloc((u64)html_stat.st_size+1, 1);
	FAC_OUT(!html_fmt, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
	const s64 read_ret = read(html_fd, html_fmt, (u64)html_stat.st_size);
	FAC_OUT(read_ret < 0, ret, out, server_log_fp, "[err] read(): %s\n", strerror(errno));
	html_fmt[html_stat.st_size] = '\0';

	static const struct fws_code_msg code_msg[] = {
		{.code = 500, .msg = "Internal Server Error"}, /* default */
		{.code = 400, .msg = "Bad Request"},
		{.code = 403, .msg = "Forbidden"},
		{.code = 404, .msg = "File Not Found"},
		{.code = 405, .msg = "Method Not Allowed"},
		{.code = 414, .msg = "URI Too Long"},
		{.code = 429, .msg = "Too Many Requests"},
		{.code = 431, .msg = "Request Header Fields Too Large"},
		{.code = 501, .msg = "Not Implemented"}
	};
	u64 msg_i = 0;
	for (u64 i=0; i<(sizeof(code_msg)/sizeof(code_msg[0])); i++) {
		if (code_msg[i].code == code) {
			msg_i = i;
			break;
		}
	}

	ret = snprintf(nullptr, 0, html_fmt, code_msg[msg_i].code, code_msg[msg_i].code, code_msg[msg_i].msg);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] snprintf(): html_fmt\n");
	u64 html_n = 0;
	html_n = (u64)ret;
	html_buf = calloc(html_n+1, 1);
	FAC_OUT(!html_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
	ret = snprintf(html_buf, html_n+1, html_fmt,
			code_msg[msg_i].code, code_msg[msg_i].code, code_msg[msg_i].msg);
	FAC_OUT(ret < 0 || ret >= (s32)html_n+1, ret, out, server_log_fp,
			"[err] snprintf(): html_fmt, (ret != [0, %lu])", html_n);

	u64 res_n = 0;
	if (code == 429) {
		static const char res_429_fmt[] =
			"HTTP/1.1 %d %s\r\nContent-Type: text/html\r\n"
			"Content-Length: %lu\r\nRetry-After: 60\r\nServer: Facooya-Web-Server\r\n"
			"Connection: close\r\n\r\n";
		ret = snprintf(nullptr, 0, res_429_fmt, code_msg[msg_i].code, code_msg[msg_i].msg, html_n);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] snprintf(): res_429_fmt\n");
		res_n = (u64)ret;
		res_buf = calloc(res_n+1, 1);
		FAC_OUT(!res_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
		ret = snprintf(res_buf, res_n+1, res_429_fmt, code_msg[msg_i].code, code_msg[msg_i].msg, html_n);
		FAC_OUT(ret < 0 || ret >= (s32)res_n+1, ret, out, server_log_fp,
				"[err] snprintf(): res_429_fmt, (ret != [0, %lu])\n", res_n);

	} else {
		static const char res_err_fmt[] =
			"HTTP/1.1 %d %s\r\nContent-Type: text/html\r\nContent-Length: %lu\r\n"
			"Server: Facooya-Web-Server\r\nConnection: close\r\n\r\n";
		ret = snprintf(nullptr, 0, res_err_fmt, code_msg[msg_i].code, code_msg[msg_i].msg, html_n);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] snprintf(): res_err_fmt\n");
		res_n = (u64)ret;
		res_buf = calloc(res_n+1, 1);
		FAC_OUT(!res_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
		ret = snprintf(res_buf, res_n+1, res_err_fmt, code_msg[msg_i].code, code_msg[msg_i].msg, html_n);
		FAC_OUT(ret < 0 || ret >= (s32)res_n+1, ret, out, server_log_fp,
				"[err] snprintf(): res_err_fmt, (ret != [0, %lu])\n", res_n);
	}

	ret = net_443_write(app, client_ctx, res_buf, res_n);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_write(): res_buf\n");
	ret = net_443_write(app, client_ctx, html_buf, html_n);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_write(): html_buf\n");

	ret = 0;
out:
	FAC_FREE(res_buf, free, nullptr);
	FAC_FREE(html_buf, free, nullptr);
	FAC_FREE(html_fmt, free, nullptr);
	FAC_FREE(html_fd, close, -1);
	return ret;
}
