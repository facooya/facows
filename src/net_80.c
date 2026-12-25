/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "net.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>

#include "types.h"
#include "fac/types.h"
#include "fac/out.h"

s32 net_80_443_redir(const struct fws_app *app, s32 client_80_fd, const struct fws_conf *conf_p,
		struct fws_http_req *http_req, struct fws_data_ctx *client) {
	char *res_buf = nullptr;
	s32 ret = -1;

	/* Receive request header */
	constexpr u32 recv_buf_cap = 8192;
	constexpr u32 recv_max = recv_buf_cap - 1;
	char recv_buf[recv_buf_cap] = {};
	u32 recv_acc = 0;
	while (true) {
		s64 recv_size = recv(client_80_fd, recv_buf, recv_max, 0);
		if (recv_size == 0) break;
		if (recv_size < 0) {
			/* TODO: epoll EAGAIN */
			if (errno == EAGAIN) break;
			FAC_OUT(true, ret, out, app->error_log_fp, "[err] recv(): %s\n", strerror(errno));
		}

		recv_acc += (u32)recv_size;
		FAC_OUT(recv_acc > recv_max, ret, out, app->error_log_fp, "[err] (recv_acc > recv_max)\n");
		client->has_req = true;
		recv_buf[recv_acc] = '\0';

		static constexpr char nl2_str[] = "\r\n\r\n";
		const char *nl2 = memmem(recv_buf, recv_acc, nl2_str, sizeof(nl2_str)-1);
		if (nl2) break;
	}

	client->has_req = true;
	memcpy(client->req_buf, recv_buf, recv_acc);

	/* Parsing URI */
	http_req->subdomain[0] = '\0';
	http_req->uri[0] = '\0';
	const char *p_start = recv_buf;
	const char *p_end = memchr(p_start, ' ', sizeof(http_req->method));
	FAC_OUT(!p_end, ret, out, app->error_log_fp, "[err] memchr(): ' '\n");
	s64 n = p_end - p_start;
	FAC_OUT(n < 0 || (u64)n >= sizeof(http_req->method), ret, out, app->error_log_fp,
			"[err] (n != [0, %lu])\n", sizeof(http_req->method)-1);
	p_start += n + 1;
	p_end = memchr(p_start, ' ', sizeof(http_req->uri));
	FAC_OUT(!p_end, ret, out, app->error_log_fp, "[err] memchr(): ' '\n");
	n = p_end - p_start;
	FAC_OUT(n < 0 || (u64)n >= sizeof(http_req->uri), ret, out, app->error_log_fp,
			"[err] (n != [0, %lu])\n", sizeof(http_req->uri)-1);
	memcpy(http_req->uri, p_start, (u64)n);
	http_req->uri[n] = '\0';

	static constexpr char nl_str[] = "\r\n";
	p_start = recv_buf;
	p_end = memmem(p_start, 1024, nl_str, sizeof(nl_str)-1);
	FAC_OUT(!p_end, ret, out, app->error_log_fp, "[err] memmem(): \\r\\n\n");
	p_start = p_end + 2;

	/* Parsing subdomain */
	const u64 domain_len = strnlen(conf_p->domain, sizeof(conf_p->domain));
	FAC_OUT(domain_len == sizeof(conf_p->domain), ret, out, app->error_log_fp,
			"[err] strnlen(): domain_len\n");
	while (true) {
		ret = memcmp(p_start, nl_str, sizeof(nl_str)-1);
		if (ret == 0) break;

		static constexpr char host_key_str[] = "Host:";
		ret = strncasecmp(p_start, host_key_str, sizeof(host_key_str)-1);
		if (ret == 0) break;

		p_end = memmem(p_start, 1024, nl_str, sizeof(nl_str)-1);
		FAC_OUT(!p_end, ret, out, app->error_log_fp, "[err] memmem(): \\r\\n\n");
		p_start = p_end + 2;
	}

	p_end = memchr(p_start, ':', 64);
	FAC_OUT(!p_end, ret, out, app->error_log_fp, "[err] memchr(): ':'\n");
	p_start = p_end + 1;
	while (*p_start == ' ') p_start++;

	ret = memcmp(p_start, conf_p->domain, domain_len);
	if (ret == 0) {
		static constexpr char www_str[] = "www";
		memcpy(http_req->subdomain, www_str, sizeof(www_str));
	} else {
		p_end = p_start;
		for (u64 i=0; i<sizeof(http_req->subdomain); i++) {
			if (p_end[i] == '.') {
				p_end += i;
				break;
			}
		}
		n = p_end - p_start;
		FAC_OUT(n < 0, ret, out, app->error_log_fp, "[err] (n < 0)\n");
		memcpy(http_req->subdomain, p_start, (u64)n);
		http_req->subdomain[n] = '\0';
	}

	constexpr s32 host_buf_cap = 512;
	char host_buf[host_buf_cap] = {};
	if (conf_p->https_port == 443) {
		ret = snprintf(host_buf, host_buf_cap, "%s.%s", http_req->subdomain, conf_p->domain);
	} else {
		ret = snprintf(host_buf, host_buf_cap, "%s.%s:%hu",
				http_req->subdomain, conf_p->domain, conf_p->https_port);
	}
	FAC_OUT(ret < 0 || ret >= host_buf_cap, ret, out, app->error_log_fp, "[err] snprintf(): %d\n", ret);

	static constexpr char res_301_fmt[] = "HTTP/1.1 301 Moved Permanently\r\n"
		"Location: https://%s%s\r\nContent-Length: 0\r\nConnection: close\r\n"
		"Server: Facooya-Web-Server\r\n\r\n";
	ret = snprintf(nullptr, 0, res_301_fmt, host_buf, http_req->uri);
	FAC_OUT(ret < 0 || ret+1 > FAC_S32_MAX, ret, out, app->error_log_fp,
			"[err] snprintf(): (ret != [0, S32_MAX-1])\n");
	const u32 res_n = (u32)ret + 1;

	res_buf = calloc(res_n, 1);
	FAC_OUT(!res_buf, ret, out, app->error_log_fp,
			"[err] calloc(): res_buf: %s\n", strerror(errno));
	ret = snprintf(res_buf, res_n, res_301_fmt, host_buf, http_req->uri);
	FAC_OUT(ret < 0 || ret >= (s32)res_n, ret, out, app->error_log_fp,
			"[err] snprintf(): (ret != [0, %u]\n", res_n-1);
	const s64 send_ret = send(client_80_fd, res_buf, strnlen(res_buf, res_n), 0);
	FAC_OUT(send_ret < 0, ret, out, app->error_log_fp, "[err] send(): %s\n", strerror(errno));

	ret = 0;
out:
	FAC_FREE(res_buf, free, nullptr);
	return ret;
}
