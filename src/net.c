/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "net.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include "types.h"
#include "fac/types.h"
#include "fac/out.h"

s32 net_server_init(const struct fws_app *app, u16 port) {
	s32 server_fd = -1;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;
	struct sockaddr_in6 server_addr = {};
	const s32 opt = 1;

	server_fd = socket(AF_INET6, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0);
	FAC_OUT(server_fd < 0, ret, out, server_log_fp,
			"[err] socket(): port: %hu, %s\n", port, strerror(errno));
	ret = setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
	FAC_OUT(ret < 0, ret, out, server_log_fp,
			"[err] setsockopt(): port: %hu, %s\n", port, strerror(errno));
	memset(&server_addr, 0, sizeof(server_addr));
	server_addr.sin6_family = AF_INET6;
	server_addr.sin6_addr = in6addr_any;
	server_addr.sin6_port = htons(port);

	errno = 0;
	ret = bind(server_fd, (struct sockaddr*)&server_addr, sizeof(server_addr));
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] bind(): port: %hu, %s\n", port, strerror(errno));
	ret = listen(server_fd, 128);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] listen(): port: %hu, %s\n", port, strerror(errno));

	ret = 0;
out:
	if (ret < 0) {
		FAC_FREE(server_fd, close, -1);
		return ret;
	}
	return server_fd;
}
