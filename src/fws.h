/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#ifndef FWS_H
#define FWS_H

#include "types.h"
#include "fac/types.h"

void fws_child_run(const struct fws_app *app, struct fws_child_ctx *child_ctx);
s32 fws_parent_run(const struct fws_app *app, struct fws_parent_ctx *parent_ctx);

#endif
