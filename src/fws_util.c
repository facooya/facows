/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "util.h"
#include <string.h>
#include <errno.h>
#include <time.h>

#include "types.h"
#include "fac/types.h"
#include "fac/out.h"

s32 fws_util_time_get(const struct fws_app *app, char *time_dst, u64 time_sz) {
	s32 ret = -1;

	s64 raw_time = time(nullptr);
	FAC_OUT(raw_time == (s64)-1, ret, out, app->server_log_fp, "[err] time(): %s\n", strerror(errno));
	struct tm *tm = gmtime(&raw_time);
	FAC_OUT(!tm, ret, out, app->server_log_fp, "[err] gmtime(): %s\n", strerror(errno));
	const u64 strftime_ret = strftime(time_dst, time_sz, "%Y-%m-%d %H:%M:%S", tm);
	FAC_OUT(strftime_ret == 0, ret, out, app->server_log_fp, "[err] strftime()\n");

	ret = 0;
out:
	return ret;
}
