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

s32 net_80_443_redir(s32 client_80_fd, const struct fws_conf *conf_p) {
	static const char res_301_fmt[] = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s%s\r\nContent-Length: 0\r\nConnection: close\r\nServer: Facooya-Web-Server\r\n\r\n";
	static const char nl_str[] = "\r\n";
	static const char nl2_str[] = "\r\n\r\n";
	static const char host_key_str[] = "Host:";
	static const char www_str[] = "www";
	char *res_buf = nullptr;
	s32 ret = -1;
	const char *ret_p = nullptr;

	/* Receive request header */
	constexpr u32 recv_buf_cap = 8192;
	constexpr u32 recv_max = recv_buf_cap - 1;
	char recv_buf[recv_buf_cap] = {0};
	u64 recv_acc = 0;
	while (true) {
		s64 recv_size = recv(client_80_fd, recv_buf, sizeof(recv_buf)-1, 0);
		if (recv_size < 0) {
			if (errno == EAGAIN) {
				break;
			}
			ret = -1;
			goto out;
		}
		if (recv_size == 0) {
			break;
		}

		recv_acc += (u64)recv_size;
		recv_buf[recv_acc] = '\0';

		if (recv_acc >= recv_max) {
			ret = -1;
			goto out;
		}

		ret_p = memmem(recv_buf, (u64)recv_acc, nl2_str, sizeof(nl2_str)-1);
		if (ret_p != nullptr) {
			break;
		}
	}

	/* Parsing URI */
	struct fws_http_req http_req = {0};
	http_req.subdomain[0] = '\0';
	http_req.uri[0] = '\0';
	const char *p_start = recv_buf;
	const char *p_end = memchr(p_start, ' ', sizeof(http_req.method));
	if (p_end == nullptr) {
		ret = -1;
		goto out;
	}
	s64 n = p_end - p_start;
	if (n < 0 || (u64)n >= sizeof(http_req.method)) {
		ret = -1;
		goto out;
	}
	p_start += n + 1;
	p_end = memchr(p_start, ' ', sizeof(http_req.uri));
	if (p_end == nullptr) {
		ret = -1;
		goto out;
	}
	n = p_end - p_start;
	if (n < 0 || (u64)n >= sizeof(http_req.uri)) {
		ret = -1;
		goto out;
	}
	memcpy(http_req.uri, p_start, (u64)n);
	http_req.uri[n] = '\0';

	p_start = recv_buf;
	p_end = memmem(p_start, 1024, nl_str, sizeof(nl_str)-1);
	if (p_end == nullptr) {
		ret = -1;
		goto out;
	}
	p_start = p_end + 2;

	/* Parsing subdomain */
	const u64 domain_len = strnlen(conf_p->domain, sizeof(conf_p->domain));
	if (domain_len == sizeof(conf_p->domain)) {
		ret = -1;
		goto out;
	}
	while (true) {
		ret = memcmp(p_start, nl_str, sizeof(nl_str)-1);
		if (ret == 0) {
			break;
		}

		ret = strncasecmp(p_start, host_key_str, sizeof(host_key_str)-1);
		if (ret == 0) {
			if (http_req.subdomain[0] != '\0') {
				ret = -1;
				goto out;
			}

			p_end = memchr(p_start, ':', 64);
			if (p_end == nullptr) {
				ret = -1;
				goto out;
			}
			p_start = p_end + 1;
			while (*p_start == ' ') {
				p_start++;
			}

			ret = memcmp(p_start, conf_p->domain, domain_len);
			if (ret == 0) {
				memcpy(http_req.subdomain, www_str, sizeof(www_str));
			} else {
				p_end = p_start;
				for (u64 i=0; i<sizeof(http_req.subdomain); i++) {
					if (p_end[i] == '.') {
						p_end += i;
						break;
					}
				}

				n = p_end - p_start;
				if (n < 0) {
					ret = -1;
					goto out;
				}
				memcpy(http_req.subdomain, p_start, (u64)n);
				http_req.subdomain[n] = '\0';
			}
			break;
		}

		p_end = memmem(p_start, 1024, nl_str, sizeof(nl_str)-1);
		if (p_end == nullptr) {
			ret = -1;
			goto out;
		}
		p_start = p_end + 2;
	}

	constexpr s32 host_buf_cap = 512;
	char host_buf[host_buf_cap] = {};
	if (conf_p->https_port == 443) {
		ret = snprintf(host_buf, host_buf_cap, "%s.%s", http_req.subdomain, conf_p->domain);
	} else {
		ret = snprintf(host_buf, host_buf_cap, "%s.%s:%hu",
				http_req.subdomain, conf_p->domain, conf_p->https_port);
	}
	FAC_OUT(ret < 0 || ret >= host_buf_cap, ret, out, "[err] snprintf(): %d\n", ret);

	ret = snprintf(nullptr, 0, res_301_fmt, host_buf, http_req.uri);
	if (ret < 0 || ret+1 > FAC_S32_MAX) {
		ret = -1;
		goto out;
	}
	const u32 res_n = (u32)ret + 1;

	res_buf = calloc(res_n, 1);
	if (res_buf == nullptr) {
		ret = -1;
		goto out;
	}
	snprintf(res_buf, res_n, res_301_fmt, host_buf, http_req.uri);
	const s64 send_ret = send(client_80_fd, res_buf, strnlen(res_buf, res_n), 0);
	if (send_ret < 0) {
		ret = -1;
		goto out;
	}

	ret = 0;
out:
	free(res_buf);
	res_buf = nullptr;
	return ret;
}
