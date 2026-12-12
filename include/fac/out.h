/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#ifndef FAC_OUT_H
#define FAC_OUT_H

#include "fac/err.h"

#define FAC_OUT(cond, ret, jmp, ...) \
	do { \
		if (cond) { \
			__VA_OPT__(FAC_ERR(__VA_ARGS__);) \
			(ret) = -1; \
			goto jmp; \
		} \
	} while (false)

#define FAC_FREE(target, func, val) \
	do { \
		if ((target) != (val)) { \
			(func)(target); \
			(target) = (val); \
		} \
	} while (false)

#endif
