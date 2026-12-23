/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "fws.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <assert.h>
#include <errno.h>

#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <nftables/libnftables.h>

#include "types.h"
#include "net.h"
#include "file.h"
#include "fac/types.h"
#include "fac/log.h"
#include "fac/out.h"

constexpr u64 nft_arr_cap = 1024;

static s32 _fws_80_run(const struct fws_app *app, struct fws_data_ctx *data_ctx_p);
static s32 _fws_443_run(const struct fws_app *app, struct fws_data_ctx *data_ctx_p);

void fws_child_run(const struct fws_app *app, struct fws_child_ctx *child_ctx_p) {
	SSL_CTX *ssl_ctx_p = nullptr;
	struct fws_nft *nft_arr_p = nullptr;
	struct fws_data_ctx *http_data_ctx_p = nullptr;
	struct fws_data_ctx *https_data_ctx_p = nullptr;
	struct fws_data_ctx *timer_data_ctx_p = nullptr;
	s32 fws_epfd = -1;
	s32 timer_fd = -1;
	s32 server_http_fd = -1;
	s32 server_https_fd = -1;
	s32 client_http_fd = -1;
	s32 client_fd = -1;
	s32 ret = -1;
	FAC_FREE(child_ctx_p->pipe_read_fd, close, -1);

	nft_arr_p = calloc(nft_arr_cap, sizeof(struct fws_nft));
	FAC_OUT(!nft_arr_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));

	ret = net_443_init(app, (u8**)&ssl_ctx_p, child_ctx_p->conf_p);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] net_443_init()\n");

	server_http_fd = net_server_init(app, child_ctx_p->conf_p->http_port);
	FAC_OUT(server_http_fd < 0, ret, out, stderr, "[err] net_server_init(): HTTP\n");
	server_https_fd = net_server_init(app, child_ctx_p->conf_p->https_port);
	FAC_OUT(server_https_fd < 0, ret, out, stderr, "[err] net_server_init(): HTTPS\n");

	static const char *uname_str_arr[] = {"www-data", "apache", "http", "nobody"};
	struct passwd *passwd_p = nullptr;
	constexpr u64 uname_arr_cnt = sizeof(uname_str_arr) / sizeof(uname_str_arr[0]);
	bool is_uname_found = false;
	for (u64 i=0; i<uname_arr_cnt; i++) {
		passwd_p = getpwnam(uname_str_arr[i]);
		if (passwd_p) {
			is_uname_found = true;
			break;
		}
	}
	FAC_OUT(!is_uname_found, ret, out, stderr, "[err] (!is_uname_found), %s, %s, %s, %s\n",
			uname_str_arr[0], uname_str_arr[1], uname_str_arr[2], uname_str_arr[3]);

	ret = setgid(passwd_p->pw_gid);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] setgid(): %s\n", strerror(errno));
	ret = setuid(passwd_p->pw_uid);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] setuid(): %s\n", strerror(errno));

	timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK|TFD_CLOEXEC);
	FAC_OUT(timer_fd < 0, ret, out, stderr, "[err] timerfd_create(): %s\n", strerror(errno));

	struct itimerspec nft_swap_timer = {};
	nft_swap_timer.it_interval.tv_sec = child_ctx_p->conf_p->lim_swap_time;
	nft_swap_timer.it_value.tv_sec = child_ctx_p->conf_p->lim_swap_time;

	ret = timerfd_settime(timer_fd, 0, &nft_swap_timer, nullptr);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] timerfd_settime(): %s\n", strerror(errno));

	constexpr u32 max_event = 32;
	struct epoll_event fws_ctl = {};
	struct epoll_event fws_event[max_event] = {};
	fws_epfd = epoll_create1(0);
	FAC_OUT(fws_epfd < 0, ret, out, stderr, "[err] epoll_create1(): %s\n", strerror(errno));

	/* [epoll_add] HTTP */
	http_data_ctx_p = calloc(1, sizeof(struct fws_data_ctx));
	FAC_OUT(!http_data_ctx_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));
	http_data_ctx_p->conf_p = child_ctx_p->conf_p;
	http_data_ctx_p->ssl_ctx_opq_p = nullptr;
	http_data_ctx_p->fd = server_http_fd;
	http_data_ctx_p->event = EPOLLIN;
	fws_ctl.events = EPOLLIN;
	fws_ctl.data.ptr = http_data_ctx_p;
	ret = epoll_ctl(fws_epfd, EPOLL_CTL_ADD, server_http_fd, &fws_ctl);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] epoll_ctl(): %s\n", strerror(errno));

	/* [epoll_add] HTTPS */
	https_data_ctx_p = calloc(1, sizeof(struct fws_data_ctx));
	FAC_OUT(!https_data_ctx_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));
	https_data_ctx_p->fd = server_https_fd;
	https_data_ctx_p->event = EPOLLIN;
	fws_ctl.events = EPOLLIN;
	fws_ctl.data.ptr = https_data_ctx_p;
	ret = epoll_ctl(fws_epfd, EPOLL_CTL_ADD, server_https_fd, &fws_ctl);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] epoll_ctl(): %s\n", strerror(errno));

	/* [epoll_add] Timer */
	timer_data_ctx_p = calloc(1, sizeof(struct fws_data_ctx));
	FAC_OUT(!timer_data_ctx_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));
	timer_data_ctx_p->fd = timer_fd;
	timer_data_ctx_p->event = EPOLLIN;
	fws_ctl.events = EPOLLIN;
	fws_ctl.data.ptr = timer_data_ctx_p;
	ret = epoll_ctl(fws_epfd, EPOLL_CTL_ADD, timer_fd, &fws_ctl);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] epoll_ctl(): %s\n", strerror(errno));

	_Atomic s32 *sig_flag_p = child_ctx_p->sig_flag;
	printf("Facows start\n");
	while (true) {
		errno = 0;
		s32 event_n = epoll_wait(fws_epfd, fws_event, max_event, -1);
		bool sig_cond = (*sig_flag_p == SIGINT) || (*sig_flag_p == SIGTERM);
		if (sig_cond) break;
		FAC_OUT(event_n < 0, ret, out, stderr, "[err] epoll_wait(): %s\n", strerror(errno));

		for (s32 i=0; i<event_n; i++) {
			struct sockaddr_in6 client_addr = {};
			u32 client_addr_len = (u32)sizeof(client_addr);
			struct fws_data_ctx *data_ctx_p = fws_event[i].data.ptr;
			if (data_ctx_p->fd == server_http_fd) {
				/* Server HTTP */
				client_http_fd = accept4(server_http_fd, (struct sockaddr*)&client_addr,
						&client_addr_len, SOCK_NONBLOCK|SOCK_CLOEXEC);
				if (client_http_fd < 0) {
					if (errno == EAGAIN) continue;
					FAC_LOG(stderr, "[err] accept4(): HTTP, %s\n", strerror(errno));
					continue;
				}

				struct fws_data_ctx *ctl_data_ctx_p = calloc(1, sizeof(struct fws_data_ctx));
				FAC_OUT(!ctl_data_ctx_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));

				/*ret = time_ip_get(app, client_addr.sin6_addr.s6_addr,
						ctl_data_ctx_p->time, ctl_data_ctx_p->ip);
				if (ret < 0) FAC_LOG(server_log_fp, "[err] time_ip_get()\n");*/

				memcpy(ctl_data_ctx_p->client_ip_buf, client_addr.sin6_addr.s6_addr,
						sizeof(client_addr.sin6_addr.s6_addr));
				ctl_data_ctx_p->write_fd = child_ctx_p->pipe_write_fd;
				ctl_data_ctx_p->conf_p = child_ctx_p->conf_p;
				ctl_data_ctx_p->fd = client_http_fd;
				ctl_data_ctx_p->ssl_ctx_opq_p = nullptr;
				ctl_data_ctx_p->event = EPOLLIN;

				fws_ctl.events = EPOLLIN;
				fws_ctl.data.ptr = ctl_data_ctx_p;
				ret = epoll_ctl(fws_epfd, EPOLL_CTL_ADD, client_http_fd, &fws_ctl);
				if (ret < 0) {
					FAC_LOG(app->server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
					FAC_FREE(client_http_fd, close, -1);
					FAC_FREE(ctl_data_ctx_p, free, nullptr);
					continue;
				}
				continue;

			} else if (data_ctx_p->fd == server_https_fd) {
				/* Server HTTPS */
				client_fd = accept4(server_https_fd, (struct sockaddr*)&client_addr,
						&client_addr_len, SOCK_NONBLOCK|SOCK_CLOEXEC);
				if (client_fd < 0) {
					if (errno == EAGAIN) continue;
					FAC_LOG(stderr, "accept4(): HTTPS, %s\n", strerror(errno));
					continue;
				}
				constexpr s32 opt_one = 1;
				ret = setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &opt_one, (u32)sizeof(opt_one));
				FAC_OUT(ret < 0, ret, out, stderr, "[err] setsockopt(): %s\n", strerror(errno));

				struct fws_data_ctx *ctl_data_ctx_p = calloc(1, sizeof(struct fws_data_ctx));
				FAC_OUT(!ctl_data_ctx_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));
				memcpy(ctl_data_ctx_p->client_ip_buf, client_addr.sin6_addr.s6_addr,
						sizeof(client_addr.sin6_addr.s6_addr));
				ctl_data_ctx_p->write_fd = child_ctx_p->pipe_write_fd;
				ctl_data_ctx_p->nft_arr_p = nft_arr_p;
				ctl_data_ctx_p->sig_flag = sig_flag_p;
				ctl_data_ctx_p->conf_p = child_ctx_p->conf_p;
				ctl_data_ctx_p->fd = client_fd;
				ctl_data_ctx_p->ssl_ctx_opq_p = (u8*)ssl_ctx_p;
				ctl_data_ctx_p->epfd = fws_epfd;
				ctl_data_ctx_p->ctl_opq_p = (u8*)&fws_ctl;
				ctl_data_ctx_p->event = EPOLLIN;

				fws_ctl.events = EPOLLIN;
				fws_ctl.data.ptr = ctl_data_ctx_p;
				ret = epoll_ctl(fws_epfd, EPOLL_CTL_ADD, client_fd, &fws_ctl);
				if (ret < 0) {
					FAC_LOG(app->server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
					FAC_FREE(client_fd, close, -1);
					FAC_FREE(ctl_data_ctx_p, free, nullptr);
					continue;
				}
				continue;

			} else if (data_ctx_p->fd == timer_fd) {
				/* Timer */
				u64 timer_event_free = 0;
				const s64 read_ret = read(timer_fd, &timer_event_free, sizeof(timer_event_free));
				if (read_ret < 0) {
					if (errno == EAGAIN) continue;
					FAC_LOG(app->server_log_fp, "[err] read(): timer, %s\n", strerror(errno));
					continue;
				}
				memset(nft_arr_p, 0, sizeof(struct fws_nft)*nft_arr_cap);

				ret = fflush(app->access_log_fp);
				if (ret < 0) FAC_LOG(app->server_log_fp,
						"[err] fflush(): access_log_fp, %s\n", strerror(errno));
				ret = fflush(app->error_log_fp);
				if (ret < 0) FAC_LOG(app->server_log_fp,
						"[err] fflush(): error_log_fp, %s\n", strerror(errno));
				ret = fflush(app->error_dump_log_fp);
				if (ret < 0) FAC_LOG(app->server_log_fp,
						"[err] fflush(): error_dump_fp, %s\n", strerror(errno));
				ret = fflush(app->server_log_fp);
				if (ret < 0) FAC_LOG(stderr, "[err] fflush(): server_log_fp, %s\n", strerror(errno));
				continue;
			}

			/* Client */
			if (data_ctx_p->ssl_ctx_opq_p == nullptr) {
				client_http_fd = -1;
				ret = _fws_80_run(app, data_ctx_p);
				//if (ret < 0) FAC_LOG(error_log_fp, "[err] _fws_80_run()\n");
				continue;
			} else {
				client_fd = -1;
				ret = _fws_443_run(app, data_ctx_p);
				//if (ret < 0) FAC_LOG(error_log_fp, "[err] _fws_443_run()\n");
				continue;
			}
		}
	}

	ret = 0;
out:
	if (ret < 0) ret *= 1;
	FAC_FREE(ssl_ctx_p, SSL_CTX_free, nullptr);
	FAC_FREE(nft_arr_p, free, nullptr);
	FAC_FREE(http_data_ctx_p, free, nullptr);
	FAC_FREE(https_data_ctx_p, free, nullptr);
	FAC_FREE(timer_data_ctx_p, free, nullptr);

	FAC_FREE(client_http_fd, close, -1);
	FAC_FREE(client_fd, close, -1);
	FAC_FREE(timer_fd, close, -1);
	FAC_FREE(server_http_fd, close, -1);
	FAC_FREE(server_https_fd, close, -1);
	FAC_FREE(fws_epfd, close, -1);
	FAC_FREE(child_ctx_p->pipe_read_fd, close, -1);
	FAC_FREE(child_ctx_p->pipe_write_fd, close, -1);
	_exit(ret);
}

s32 fws_parent_run(const struct fws_app *app, struct fws_parent_ctx *parent_ctx_p) {
	struct nft_ctx *nft_ctx = nullptr;
	//FILE *web_log_fp = nullptr;
	s32 ep_fd = -1;
	s32 ret = -1;
	FAC_FREE(parent_ctx_p->pipe_write_fd, close, -1);

	nft_ctx = nft_ctx_new(NFT_CTX_DEFAULT);
	FAC_OUT(!nft_ctx, ret, out, stderr, "[err] nft_ctx_new(): %s\n", strerror(errno));

	/*constexpr u32 web_log_path_buf_cap = 256;
	char web_log_path_buf[web_log_path_buf_cap] = {};
	static constexpr char web_log_file_str[] = "/web.log";
	ret = file_path_merge(parent_ctx_p->conf_p->log_path, web_log_file_str,
			web_log_path_buf, web_log_path_buf_cap);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] file_path_merge()\n");

	web_log_fp = fopen(web_log_path_buf, "a");
	FAC_OUT(!web_log_fp, ret, out, stderr, "[err] fopen(): %s\n", strerror(errno));*/

	struct epoll_event ep_ctl = {};
	struct epoll_event ep_event = {};
	ep_fd = epoll_create1(0);
	FAC_OUT(ep_fd < 0, ret, out, stderr, "[err] epoll_create1(): %s\n", strerror(errno));
	ep_ctl.events = EPOLLIN;
	ep_ctl.data.fd = parent_ctx_p->pipe_read_fd;
	ret = epoll_ctl(ep_fd, EPOLL_CTL_ADD, parent_ctx_p->pipe_read_fd, &ep_ctl);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] epoll_ctl(): %s\n", strerror(errno));

	while (true) {
		errno = 0;
		ret = epoll_wait(ep_fd, &ep_event, 1, -1);
		if (ret < 0) {
			const s32 ep_err = errno;
			_Atomic s32 *sig_flag_p = parent_ctx_p->sig_flag;
			const s32 sig_cond = (*sig_flag_p == SIGINT || *sig_flag_p == SIGTERM);
			const s32 ep_cond = (ep_err == EINTR && sig_cond);
			if (ep_cond == 1) break;
			FAC_OUT(true, ret, out, stderr, "[err] epoll_wait(): %s\n", strerror(errno));
		}

		if (ep_event.events & (EPOLLIN|EPOLLHUP)) {
			constexpr u32 read_buf_cap = 8192;
			char read_buf[read_buf_cap] = {};
			bool has_read_err = false;
			s64 read_acc = 0;
			while (true) {
				if (read_acc >= read_buf_cap) {
					FAC_LOG(app->server_log_fp,
							"[err] (read_acc >= read_buf_cap), (%ld >= %u)\n", read_acc, read_buf_cap);
					break;
				}
				s32 read_n = (s32)((s64)sizeof(read_buf) - read_acc) - 1;
				if (read_n < 0) {
					FAC_LOG(app->server_log_fp, "[err] (read_n < 0)\n");
					break;
				}
				const s64 read_ret = read(ep_event.data.fd, read_buf+read_acc, (u32)read_n);
				if (read_ret <= 0) {
					if (read_ret == 0) {
						has_read_err = true;
						break;
					}
					if (errno == EAGAIN) break;
					FAC_LOG(app->server_log_fp,
							"[err] read(): %s, read_acc: %ld\n", strerror(errno), read_acc);
					if (ep_event.events & EPOLLHUP) {
						FAC_LOG(app->server_log_fp, "[err] (epoll_event.events == EPOLLHUP)\n");
						has_read_err = true;
						break;
					}
					has_read_err = true;
					continue;
				}
				read_acc += (s32)read_ret;
			}
			if (has_read_err) continue;
			read_buf[read_acc] = '\0';

			bool has_proc_err = false;
			char *p = read_buf;
			while (read_acc > 0) {
				u64 n = strnlen(p, (u64)read_acc);
				if (n == (u64)read_acc) {
					FAC_LOG(app->server_log_fp, "[err] strnlen(): n\n");
					has_proc_err = true;
					break;
				}

				if (*p == '1') {
					ret = net_nft_dos_ban(app, parent_ctx_p->conf_p, nft_ctx, p+1,
							parent_ctx_p->conf_p->ban_time);
					if (ret < 0) FAC_LOG(app->server_log_fp, "[err] net_nft_dos_ban()\n");
				} else if (*p == '2') {
					//fprintf(web_log_fp, "%s", p+1);
					//ret = fflush(web_log_fp);
					//if (ret < 0) FAC_LOG(stderr, "[err] fflush(): %s\n", strerror(errno));
				} else {
					FAC_LOG(app->server_log_fp,
							"[err] unknown header: %x, n: %lu, read_acc: %ld\n", *p, n, read_acc);
					has_proc_err = true;
					break;
				}

				p += (n + 1);
				read_acc -= ((s64)n + 1);
			}
			if (has_proc_err) continue;

		} else {
			FAC_LOG(app->server_log_fp, "[err] event not support: epoll_event.events: %u\n", ep_event.events);
			continue;
		}
	}

	FAC_FREE(parent_ctx_p->pipe_read_fd, close, -1);

	s32 wait_status = 0;
	ret = waitpid(parent_ctx_p->pid, &wait_status, WNOHANG);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] waitpid(): %s\n", strerror(errno));
	if (parent_ctx_p->conf_p->use_nft) {
		ret = net_nft_fini(app, parent_ctx_p->conf_p);
		FAC_OUT(ret < 0, ret, out, stderr, "[err] net_nft_fini()\n");
	}

	ret = 0;
out:
	FAC_FREE(nft_ctx, nft_ctx_free, nullptr);
	//FAC_FREE(web_log_fp, fclose, nullptr);
	FAC_FREE(ep_fd, close, -1);
	FAC_FREE(parent_ctx_p->pipe_read_fd, close, -1);
	FAC_FREE(parent_ctx_p->pipe_write_fd, close, -1);
	return ret;
}

static s32 _fws_80_run(const struct fws_app *app, struct fws_data_ctx *data_ctx_p) {
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	char web_log_buf[1024] = {};
	s64 raw_time = time(nullptr);
	FAC_OUT(raw_time == (s64)-1, ret, out, server_log_fp, "[err] time(): %s\n", strerror(errno));
	struct tm *tm = gmtime(&raw_time);
	FAC_OUT(!tm, ret, out, server_log_fp, "[err] gmtime(): %s\n", strerror(errno));
	char time_buf[32] = {};
	u64 strftime_ret = strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm);
	FAC_OUT(strftime_ret == 0, ret, out, server_log_fp, "[err] strftime()\n");
	const u8 *client_ip_buf = data_ctx_p->client_ip_buf;
	char ip_buf[INET6_ADDRSTRLEN] = {};
	inet_ntop(AF_INET6, client_ip_buf, ip_buf, INET6_ADDRSTRLEN);
	FAC_OUT(!client_ip_buf, ret, out, server_log_fp, "[err] inet_ntop(): %s\n", strerror(errno));

	struct timeval sock_tv = {};
	sock_tv.tv_sec = 2;
	sock_tv.tv_usec = 0;
	ret = setsockopt(data_ctx_p->fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&sock_tv, sizeof(sock_tv));
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] setsockopt(): %s\n", strerror(errno));

	struct fws_http_req http_req = {};
	ret = net_80_443_redir(app, data_ctx_p->fd, data_ctx_p->conf_p, &http_req);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_80_443_redir()\n");

	ret = 0;
out:
	if (ret <= 0) {
		if (http_req.subdomain[0] == '\0') {
			http_req.subdomain[0] = '-';
			http_req.subdomain[1] = '\0';
		}
		if (http_req.uri[0] == '\0') {
			http_req.uri[0] = '-';
			http_req.uri[1] = '\0';
		}
		ret = snprintf(web_log_buf, sizeof(web_log_buf), "%d%s %s %u %s %s\n", 2, time_buf, ip_buf,
				data_ctx_p->conf_p->http_port, http_req.subdomain, http_req.uri);
		if (ret < 0 || (u64)ret >= sizeof(web_log_buf)) {
			FAC_LOG(server_log_fp, "[err] log fail to record\n");
		} else {
			web_log_buf[ret] = '\0';
			write(data_ctx_p->write_fd, web_log_buf, (u64)(ret+1));
		}
		epoll_ctl(data_ctx_p->epfd, EPOLL_CTL_DEL, data_ctx_p->fd, nullptr);
		FAC_FREE(data_ctx_p->fd, close, -1);
		FAC_FREE(data_ctx_p, free, nullptr);
	}
	return ret;
}

static s32 _fws_443_run(const struct fws_app *app, struct fws_data_ctx *data_ctx_p) {
	enum fws_ssl_status : s32 {FWS_SSL_STATUS_NEW, FWS_SSL_STATUS_INIT, FWS_SSL_STATUS_ACCEPT,
		FWS_SSL_STATUS_WANT_READ, FWS_SSL_STATUS_WANT_WRITE};
	enum fws_web_log : u32 {FWS_WEB_LOG_SSL, FWS_WEB_LOG_KTLS, FWS_WEB_LOG_READ, FWS_WEB_LOG_REQ_PARSE,
		FWS_WEB_LOG_ERR_SSL, FWS_WEB_LOG_ERR_SYSCALL};
	SSL *ssl = nullptr;
	s32 ret = -1;
	s32 log_acc = 0;
	u32 log_flag = 0;
	FILE *server_log_fp = app->server_log_fp;

	const u8 *client_ip_buf = data_ctx_p->client_ip_buf;
	char ip_buf[INET6_ADDRSTRLEN] = {};
	inet_ntop(AF_INET6, client_ip_buf, ip_buf, INET6_ADDRSTRLEN);
	FAC_OUT(!client_ip_buf, ret, out, server_log_fp, "[err] inet_ntop(): %s\n", strerror(errno));

	s64 raw_time = 0;
	struct tm *fws_time = nullptr;
	raw_time = time(nullptr);
	FAC_OUT(raw_time == (s64)-1, ret, out, server_log_fp, "[err] time(): %s\n", strerror(errno));
	fws_time = gmtime(&raw_time);
	FAC_OUT(!fws_time, ret, out, server_log_fp, "[err] gmtime(): %s\n", strerror(errno));
	char time_buf[32] = {};
	u64 strftime_ret = strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", fws_time);
	FAC_OUT(strftime_ret == 0, ret, out, server_log_fp, "[err] strftime(): failed\n");

	constexpr s32 web_log_buf_cap = 1024;
	char web_log_buf[web_log_buf_cap] = {};
	memset(web_log_buf, 0, sizeof(web_log_buf));
	log_acc = snprintf(web_log_buf, (u32)web_log_buf_cap, "%d%s %s", 2, time_buf, ip_buf);
	FAC_OUT(log_acc < 0 || log_acc >= web_log_buf_cap, ret, out, server_log_fp,
			"[err] snprintf(): %d\n", log_acc);

	char err_buf[256] = {};
	u64 err_code = 0;
	if (data_ctx_p->ssl_status == FWS_SSL_STATUS_NEW) {
		SSL_CTX *ssl_ctx_p = (SSL_CTX *) data_ctx_p->ssl_ctx_opq_p;
		ERR_clear_error();
		ssl = SSL_new(ssl_ctx_p);
		if (!ssl) {
			err_code = ERR_get_error();
			ERR_error_string_n(err_code, err_buf, sizeof(err_buf));
			log_flag |= (1 << FWS_WEB_LOG_SSL);
			FAC_OUT(true, ret, out, server_log_fp, "[err] SSL_new(): %s\n", err_buf);
		}
	
		ERR_clear_error();
		ret = SSL_set_fd(ssl, data_ctx_p->fd);
		if (ret == 0) {
			err_code = ERR_get_error();
			ERR_error_string_n(err_code, err_buf, sizeof(err_buf));
			log_flag |= (1 << FWS_WEB_LOG_SSL);
			FAC_OUT(true, ret, out, server_log_fp, "[err] SSL_set_fd(): %s\n", err_buf);
		}
		data_ctx_p->ssl_opq_p = (u8*)ssl;
	} else {
		ssl = (SSL*)data_ctx_p->ssl_opq_p;
	}

	if (data_ctx_p->ssl_status != FWS_SSL_STATUS_ACCEPT) {
		struct epoll_event ctl = {};
		ERR_clear_error();
		ret = SSL_accept(ssl);
		if (ret <= 0) {
			s32 ssl_err_code = SSL_get_error(ssl, ret);
			if (ssl_err_code == SSL_ERROR_WANT_READ) {
				ctl.events = EPOLLIN;
				data_ctx_p->event = EPOLLIN;
				data_ctx_p->ssl_status = FWS_SSL_STATUS_WANT_READ;
				ctl.data.ptr = data_ctx_p;
				ret = epoll_ctl(data_ctx_p->epfd, EPOLL_CTL_MOD, data_ctx_p->fd, &ctl);
				FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
				return ssl_err_code;

			} else if (ssl_err_code == SSL_ERROR_WANT_WRITE) {
				ctl.events = EPOLLOUT;
				data_ctx_p->event = EPOLLOUT;
				data_ctx_p->ssl_status = FWS_SSL_STATUS_WANT_WRITE;
				ctl.data.ptr = data_ctx_p;
				ret = epoll_ctl(data_ctx_p->epfd, EPOLL_CTL_MOD, data_ctx_p->fd, &ctl);
				FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
				return ssl_err_code;
			}

			log_flag |= (1 << FWS_WEB_LOG_SSL);
			if (ssl_err_code == SSL_ERROR_SSL) log_flag |= (1 << FWS_WEB_LOG_ERR_SSL);
			if (ssl_err_code == SSL_ERROR_SYSCALL) log_flag |= (1 << FWS_WEB_LOG_ERR_SYSCALL);
			data_ctx_p->ssl_status = FWS_SSL_STATUS_INIT;
			FAC_OUT(true, ret, out);
		}
		ctl.events = EPOLLIN;
		data_ctx_p->event = EPOLLIN;
		data_ctx_p->ssl_status = FWS_SSL_STATUS_ACCEPT;
		ctl.data.ptr = data_ctx_p;
		ret = epoll_ctl(data_ctx_p->epfd, EPOLL_CTL_MOD, data_ctx_p->fd, &ctl);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] epoll_ctl(): %s\n", strerror(errno));
	}

	const struct fws_conf *conf_p = data_ctx_p->conf_p;
	if (conf_p->use_ktls) {
		BIO *bio = SSL_get_wbio(ssl);
		bool is_ktls = (bool)(bio && BIO_get_ktls_send(bio) == 1);
		if (!is_ktls) log_flag |= (1 << FWS_WEB_LOG_KTLS);
		bio = SSL_get_rbio(ssl);
		is_ktls = (bool)(bio && BIO_get_ktls_recv(bio) == 1);
		if (!is_ktls) log_flag |= (1 << FWS_WEB_LOG_KTLS);
	}

	struct fws_http_req http_req = {};
	/* TODO: delete write */
	if (data_ctx_p->want_write == 1) goto write;

	ret = net_443_read(app, data_ctx_p);
	if (ret < 0) {
		data_ctx_p->want_write = 0;
		data_ctx_p->file_len = 0;
		if (ret != -2) {
			log_flag |= (1 << FWS_WEB_LOG_READ);
			FAC_OUT(true, ret, out, server_log_fp, "[err] net_443_read()\n");
		} else {
			ret = -1;
			goto out;
		}
	} else if (ret == 0) {
		/* TODO */
		ret = 1;
		goto out;
	}

	ret = net_http_req_parse(app, data_ctx_p->req_buf, &http_req, conf_p->domain, sizeof(conf_p->domain));
	if (ret < 0) {
		log_flag |= (1 << FWS_WEB_LOG_REQ_PARSE);
		FAC_OUT(true, ret, out, server_log_fp, "[err] net_http_req_parse()\n");
	}

	/* webroot = webroot + subdomain */
	char web_root_buf[256] = {};
	char *web_root_buf_p = web_root_buf;
	const u64 conf_web_root_len = strnlen(conf_p->web_root, sizeof(conf_p->web_root));
	FAC_OUT(conf_web_root_len == sizeof(conf_p->web_root), ret, out, server_log_fp,
			"[err] strnlen(): conf_web_root_len\n");

	memcpy(web_root_buf_p, conf_p->web_root, conf_web_root_len);
	web_root_buf_p += conf_web_root_len;
	*web_root_buf_p = '\0';
	if (http_req.subdomain[0] != '\0') {
		*web_root_buf_p = '/';
		web_root_buf_p++;
		const u64 req_subdomain_len = strnlen(http_req.subdomain, sizeof(http_req.subdomain));
		FAC_OUT(req_subdomain_len == sizeof(http_req.subdomain), ret, out, server_log_fp,
				"[err] strnlen(): req_subdomain_len\n");
		memcpy(web_root_buf_p, http_req.subdomain, req_subdomain_len);
		web_root_buf_p += req_subdomain_len;
		*web_root_buf_p = '\0';
	}

	struct fws_file file = {};
	s32 status_code = file_parse(app, &file, &http_req, web_root_buf, sizeof(web_root_buf));
	if (status_code == 301) {
		ret = net_http_path_redir(app, &http_req, conf_p, &file, data_ctx_p);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_http_path_redir()\n");
		ret = 0;
		goto out;
	}
	FAC_OUT(status_code < 0, ret, out, server_log_fp, "[err] file_parse()\n");

	bool is_html = false;
	u64 path_n = strnlen(file.path, sizeof(file.path));
	FAC_OUT(path_n == sizeof(file.path), ret, out, server_log_fp, "[err] strnlen(): path_n\n");
	static constexpr char html_ext_str[] = ".html";
	char *path_p = file.path + path_n - (sizeof(html_ext_str) - 1);
	ret = memcmp(path_p, html_ext_str, sizeof(html_ext_str));
	if (ret == 0) is_html = true;
	memcpy(data_ctx_p->file_path, file.path, path_n+1);

	/* get nft_i */
	struct fws_nft *nft_arr = data_ctx_p->nft_arr_p;
	u32 nft_i = 0;
	for (u32 i=0; i<nft_arr_cap; i++) {
		s32 ip_cmp = memcmp(nft_arr[i].ip_buf, client_ip_buf, 16);
		if (ip_cmp == 0) {
			nft_i = i;
			break;
		}

		static constexpr char empty_ip_buf[16] = {};
		ip_cmp = memcmp(nft_arr[i].ip_buf, empty_ip_buf, 16);
		if (ip_cmp == 0) {
			nft_i = i;
			memcpy(nft_arr[nft_i].ip_buf, client_ip_buf, 16);
			break;
		}
		nft_i = i;
	}

	/* check dos at 429 */
	if (nft_arr[nft_i].html_cnt > conf_p->lim_page || nft_arr[nft_i].no_html_cnt > conf_p->lim_res) {
		nft_arr[nft_i].dos_cnt++;

		if (conf_p->use_nft && nft_arr[nft_i].dos_cnt > conf_p->ban_lim) {
			constexpr s32 nft_buf_cap = INET6_ADDRSTRLEN + 1;
			char nft_buf[nft_buf_cap] = {};
			const s32 nft_n = snprintf(nft_buf, nft_buf_cap, "%d%s", 1, ip_buf);
			FAC_OUT(nft_n < 0 || nft_n >= nft_buf_cap, ret, out, server_log_fp,
					"[err] snprintf(): %d\n", nft_n);
			nft_buf[nft_n] = '\0';
			const s64 write_ret = write(data_ctx_p->write_fd, nft_buf, (u64)(nft_n+1));
			if (write_ret < 0) FAC_LOG(server_log_fp, "[err] write(): write_ret, %s\n", strerror(errno));
		}

		status_code = 429;
		ret = net_443_err_write(app, data_ctx_p, status_code);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_err_write()\n");
		goto out;
	}

	/* check 429 */
	if (is_html || status_code != 0) {
		nft_arr[nft_i].html_cnt++;
	} else {
		nft_arr[nft_i].no_html_cnt++;
	}
	if (nft_arr[nft_i].html_cnt > conf_p->lim_page || nft_arr[nft_i].no_html_cnt > conf_p->lim_res) {
		nft_arr[nft_i].dos_cnt++;
		status_code = 429;
	}

	if (status_code != 0) {
		ret = net_443_err_write(app, data_ctx_p, status_code);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_err_write()\n");

	} else {
		struct fws_http_res http_res = {};
		s32 res_ret = net_http_res_build(app, conf_p, fws_time,  &http_req, &http_res,
				file.path, sizeof(file.path));
		FAC_OUT(res_ret < 0, ret, out, server_log_fp, "[err] net_http_res_build()\n");

		if (http_req.origin[0] != '\0') {
			http_res.is_origin_self = net_http_origin_self_check(app, &http_req, conf_p);
		}
		if (conf_p->use_hsts) http_res.hsts_max_age = conf_p->hsts_max_age;
		ret = net_443_res_write(app, data_ctx_p, &http_res, file.size, &http_req);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_res_write()\n");
		if (res_ret == 304) {
			ret = 0;
			goto out;
		}
write:
		data_ctx_p->want_write = 0;
		ret = net_443_file_write(app, data_ctx_p, data_ctx_p->file_path);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] net_443_file_write()\n");
		if (ret == 1) {
			data_ctx_p->want_write = 1;
			ret = 1;
			goto out;
		}
	}

	ret = 0;
out:
	if (data_ctx_p->ssl_status == FWS_SSL_STATUS_ACCEPT) {
		if ((u64)log_acc > sizeof(web_log_buf)-1) {
			FAC_LOG(server_log_fp, "[err] log fail to record\n");
		} else {
			log_acc += snprintf(web_log_buf+log_acc, sizeof(web_log_buf)-(u64)log_acc,
					" %02u %u %s %s %s %s %s %s %s\n",
					log_flag, data_ctx_p->conf_p->https_port,
					http_req.version, http_req.method, http_req.subdomain,
					http_req.uri, http_req.lang, http_req.os, http_req.browser);
		}

		if ((u64)log_acc > sizeof(web_log_buf)-1) {
			FAC_LOG(server_log_fp, "[err] log fail to record\n");
		} else {
			web_log_buf[log_acc] = '\0';
			const s64 write_ret = write(data_ctx_p->write_fd, web_log_buf, (u64)(log_acc+1));
			if (write_ret < 0) FAC_LOG(server_log_fp, "[err] write(): %s\n", strerror(errno));
		}
	}

	if (ret <= 0) {
		epoll_ctl(data_ctx_p->epfd, EPOLL_CTL_DEL, data_ctx_p->fd, nullptr);
		if (data_ctx_p->ssl_status == FWS_SSL_STATUS_ACCEPT) SSL_shutdown(ssl);
		FAC_FREE(ssl, SSL_free, nullptr);
		FAC_FREE(data_ctx_p->fd, close, -1);
		FAC_FREE(data_ctx_p, free, nullptr);
	}
	return ret;
}
