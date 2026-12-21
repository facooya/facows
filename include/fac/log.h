/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#ifndef FAC_LOG_H
#define FAC_LOG_H

#include <stdio.h>
#include <time.h>

static inline void fac_log_time_get(char *time_buf, u64 time_buf_cap) {
	s64 raw_time = time(nullptr);
	struct tm *gmt = nullptr;
	gmt = gmtime(&raw_time);
	strftime(time_buf, time_buf_cap, "%Y-%m-%d %H:%M:%S", gmt);
}

#define FAC_LOG(fp, fmt, ...) \
	do { \
		char fac_log_time_buf[32] = {}; \
		fac_log_time_get(fac_log_time_buf, sizeof(fac_log_time_buf)); \
		fprintf((fp), "[%s] %s:%d: %s(): " fmt, fac_log_time_buf, \
			__FILE__, __LINE__, __func__ __VA_OPT__(,) __VA_ARGS__); \
	} while (false)

#endif
