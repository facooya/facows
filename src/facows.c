/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <errno.h>
#include <string.h>
#include <assert.h>
#include <fcntl.h>
#include <unistd.h>

#include "types.h"
#include "net.h"
#include "file.h"
#include "fws.h"
#include "fac/types.h"
#include "fac/out.h"

_Atomic s32 sig_flag = -1;

static void _fws_exit(s32 sig);

s32 main(s32 argc, char **argv) {
	struct fws_parent_ctx *parent_ctx_p = nullptr;
	struct fws_child_ctx *child_ctx_p = nullptr;
	FILE *server_log_fp = nullptr;
	FILE *access_log_fp = nullptr;
	FILE *error_log_fp = nullptr;
	FILE *error_dump_log_fp = nullptr;
	s32 pipe_fds[2] = {-1, -1};
	s32 pipe_read_fd = -1;
	s32 pipe_write_fd = -1;
	s32 ret = -1;

	static constexpr char test_str[] = "test";
	/* Configuration file path */
	static constexpr char conf_path_str[] = "/etc/facows/facows.conf";
	/* Configuration file path for test */
	static constexpr char conf_test_path_str[] = "/etc/facows/facows_test.conf";
	const char *conf_path_p = conf_path_str;
	bool test_mode = false;
	if (argc == 2) {
		ret = memcmp(test_str, argv[1], sizeof(test_str));
		if (ret == 0) {
			conf_path_p = conf_test_path_str;
			test_mode = true;
		}
	}
	FAC_OUT(argc > 2, ret, out, stderr, "[err] argc: %d\n", argc);

	struct sigaction fws_sa = {};
	fws_sa.sa_handler = _fws_exit;
	ret = sigaction(SIGINT, &fws_sa, nullptr);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] sigaction(): SIGINT, %s\n", strerror(errno));
	ret = sigaction(SIGTERM, &fws_sa, nullptr);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] sigaction(): SIGTERM, %s\n", strerror(errno));
	fws_sa.sa_handler = SIG_IGN;
	ret = sigaction(SIGPIPE, &fws_sa, nullptr);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] sigaction(): SIGPIPE %s\n", strerror(errno));

	struct fws_app app = {};
	struct fws_conf conf = {};
	if (test_mode) conf.test_mode = true;
	ret = file_conf_read(&app, &conf, conf_path_p);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] file_conf_read()\n");

	/* TODO: for */
	/* [log] server.log */
	static constexpr char server_log_file_str[] = "/server.log";
	constexpr u32 server_log_path_cap = 256;
	char server_log_path[server_log_path_cap] = {};
	ret = file_path_merge(conf.log_path, server_log_file_str,
			server_log_path, server_log_path_cap);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] file_path_merge(): server_log_path\n");
	server_log_fp = fopen(server_log_path, "a");
	FAC_OUT(!server_log_fp, ret, out, stderr, "[err] fopen(): server_log_fp, %s\n", strerror(errno));
	app.server_log_fp = server_log_fp;

	/* [log] access.log */
	static constexpr char access_log_file_str[] = "/access.log";
	constexpr u32 access_log_path_cap = 256;
	char access_log_path[access_log_path_cap] = {};
	ret = file_path_merge(conf.log_path, access_log_file_str,
			access_log_path, access_log_path_cap);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] file_path_merge(): access_log_path\n");
	access_log_fp = fopen(access_log_path, "a");
	FAC_OUT(!access_log_fp, ret, out, stderr, "[err] fopen(): access_log_fp, %s\n", strerror(errno));
	app.access_log_fp = access_log_fp;

	/* [log] error.log */
	static constexpr char error_log_file_str[] = "/error.log";
	constexpr u32 error_log_path_cap = 256;
	char error_log_path[error_log_path_cap] = {};
	ret = file_path_merge(conf.log_path, error_log_file_str,
			error_log_path, error_log_path_cap);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] file_path_merge(): error_log_path\n");
	error_log_fp = fopen(error_log_path, "a");
	FAC_OUT(!error_log_fp, ret, out, stderr, "[err] fopen(): error_log_fp, %s\n", strerror(errno));
	app.error_log_fp = error_log_fp;

	/* [log] error_dump.log */
	static constexpr char error_dump_log_file_str[] = "/error_dump.log";
	constexpr u32 error_dump_log_path_cap = 256;
	char error_dump_log_path[error_dump_log_path_cap] = {};
	ret = file_path_merge(conf.log_path, error_dump_log_file_str,
			error_dump_log_path, error_dump_log_path_cap);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] file_path_merge(): error_dump_log_path\n");
	error_dump_log_fp = fopen(error_dump_log_path, "a");
	FAC_OUT(!error_dump_log_fp, ret, out, stderr,
			"[err] fopen(): error_dump_log_fp, %s\n", strerror(errno));
	app.error_dump_log_fp = error_dump_log_fp;

	if (conf.use_nft) {
		ret = net_nft_init(&app, &conf);
		FAC_OUT(ret < 0, ret, out, stderr, "[err] net_nft_init()\n");
	}

	ret = pipe2(pipe_fds, O_NONBLOCK|O_CLOEXEC);
	FAC_OUT(ret < 0, ret, out, stderr, "[err] pipe2(): %s\n", strerror(errno));
	pipe_read_fd = pipe_fds[0];
	pipe_write_fd = pipe_fds[1];

	const s32 pid = fork();
	FAC_OUT(pid < 0, ret, out, stderr, "[err] fork(): %s\n", strerror(errno));

	if (pid == 0) {
		child_ctx_p = calloc(sizeof(struct fws_child_ctx), sizeof(struct fws_child_ctx));
		FAC_OUT(!child_ctx_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));

		child_ctx_p->pipe_read_fd = pipe_read_fd;
		child_ctx_p->pipe_write_fd = pipe_write_fd;
		child_ctx_p->sig_flag = &sig_flag;
		child_ctx_p->conf_p = &conf;

		fws_child_run(&app, child_ctx_p);
		FAC_FREE(child_ctx_p, free, nullptr);

	} else {
		parent_ctx_p = calloc(sizeof(struct fws_parent_ctx), sizeof(struct fws_parent_ctx));
		FAC_OUT(!parent_ctx_p, ret, out, stderr, "[err] calloc(): %s\n", strerror(errno));

		parent_ctx_p->pipe_read_fd = pipe_read_fd;
		parent_ctx_p->pipe_write_fd = pipe_write_fd;
		parent_ctx_p->sig_flag = &sig_flag;
		parent_ctx_p->pid = pid;
		parent_ctx_p->conf_p = &conf;

		pipe_read_fd = -1;
		pipe_write_fd = -1;

		ret = fws_parent_run(&app, parent_ctx_p);
		FAC_OUT(ret < 0, ret, out);
		FAC_FREE(parent_ctx_p, free, nullptr);
	}

	ret = 0;
out:
	if (ret < 0) ret *= -1;
	FAC_FREE(child_ctx_p, free, nullptr);
	FAC_FREE(parent_ctx_p, free, nullptr);
	FAC_FREE(pipe_read_fd, close, -1);
	FAC_FREE(pipe_write_fd, close, -1);
	FAC_FREE(server_log_fp, fclose, nullptr);
	FAC_FREE(access_log_fp, fclose, nullptr);
	FAC_FREE(error_log_fp, fclose, nullptr);
	FAC_FREE(error_dump_log_fp, fclose, nullptr);
	return ret;
}

static void _fws_exit(s32 sig) {
	sig_flag = sig;
}
