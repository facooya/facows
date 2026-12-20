/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#ifndef FAC_LOG_H
#define FAC_LOG_H

#include <stdio.h>

#define FAC_LOG(fp, fmt, ...) fprintf((fp), "%s:%d: %s(): " fmt, \
		__FILE__, __LINE__, __func__ __VA_OPT__(,) __VA_ARGS__)

#endif
