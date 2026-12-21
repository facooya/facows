/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#ifndef FWS_FILE_H
#define FWS_FILE_H

#include "types.h"
#include "fac/types.h"

s32 file_parse(const struct fws_app *app, struct fws_file *file, const struct fws_http_req *http_req,
		const char *web_root, u64 web_root_n);
s32 file_conf_read(const struct fws_app *app, struct fws_conf *conf, const char *conf_path);

s32 file_path_merge(const char *s1, const char *s2, char *buf, u64 buf_cap);

#endif
