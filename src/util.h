/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#ifndef FWS_UTIL_H
#define FWS_UTIL_H

#include "types.h"
#include "fac/types.h"

s32 fws_util_time_get(const struct fws_app *app, char *time_dst, u64 time_sz);

#endif
