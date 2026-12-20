/* SPDX-License-Identifier: MIT
 *
 * Copyright 2026 Facooya and Fanone Facooya
 */

#include "net.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <arpa/inet.h>
#include <nftables/libnftables.h>

#include "types.h"
#include "fac/types.h"
#include "fac/out.h"

static const char nft_init_fmt[] =
	"add table netdev facows;\n"
	"delete table netdev facows;\n"
	"add table inet facows;\n"
	"delete table inet facows;\n"
	"table netdev facows {\n"
		"set facows_ban4 {type ipv4_addr; flags timeout;}\n"
		"set facows_ban6 {type ipv6_addr; flags timeout;}\n"
		"set facows_flood4 {type ipv4_addr; flags dynamic;}\n"
		"set facows_flood6 {type ipv6_addr; flags dynamic;}\n"
		"chain facows_ingress {\n"
			"type filter hook ingress device \"%7$s\" priority -300; policy accept;\n"
			"ip saddr @facows_ban4 drop;\n"
			"ip6 saddr @facows_ban6 drop;\n"
			"ip protocol tcp tcp dport {%4$d, %5$d %6$s} update @facows_flood4 {ip saddr limit rate over %1$d/second burst %2$d packets} update @facows_ban4 {ip saddr timeout %3$dm} drop;\n"
			"ip6 nexthdr tcp tcp dport {%4$d, %5$d %6$s} update @facows_flood6 {ip6 saddr limit rate over %1$d/second burst %2$d packets} update @facows_ban6 {ip6 saddr timeout %3$dm} drop;\n"
		"}\n"
	"}\n"
	"table inet facows {\n"
		"set facows_ports {type inet_service; flags interval; elements={%4$d, %5$d %6$s};}\n"
		"chain facows_input {\n"
			"type filter hook input priority 0; policy drop;\n"
			"iif \"lo\" accept;\n"
			"ct state established,related accept;\n"
			"tcp dport @facows_ports accept;\n"
		"}\n"
	"}";

static const char nft_init_test_fmt[] =
	"add table netdev facows_test;\n"
	"delete table netdev facows_test;\n"
	"add table inet facows_test;\n"
	"delete table inet facows_test;\n"
	"table netdev facows_test {\n"
		"set facows_ban4 {type ipv4_addr; flags timeout;}\n"
		"set facows_ban6 {type ipv6_addr; flags timeout;}\n"
		"set facows_flood4 {type ipv4_addr; flags dynamic;}\n"
		"set facows_flood6 {type ipv6_addr; flags dynamic;}\n"
		"chain facows_ingress {\n"
			"type filter hook ingress device \"%7$s\" priority -301; policy accept;\n"
			"ip saddr @facows_ban4 drop;\n"
			"ip6 saddr @facows_ban6 drop;\n"
			"ip protocol tcp tcp dport {%4$d, %5$d %6$s} update @facows_flood4 {ip saddr limit rate over %1$d/second burst %2$d packets} update @facows_ban4 {ip saddr timeout %3$dm} drop;\n"
			"ip6 nexthdr tcp tcp dport {%4$d, %5$d %6$s} update @facows_flood6 {ip6 saddr limit rate over %1$d/second burst %2$d packets} update @facows_ban6 {ip6 saddr timeout %3$dm} drop;\n"
		"}\n"
	"}\n"
	"table inet facows_test {\n"
		"set facows_ports {type inet_service; flags interval; elements={%4$d, %5$d %6$s};}\n"
		"chain facows_input {\n"
			"type filter hook input priority 0; policy drop;\n"
			"iif \"lo\" accept;\n"
			"ct state established,related accept;\n"
			"tcp dport @facows_ports accept;\n"
		"}\n"
	"}";

static s32 _name_get(const struct fws_app *app, char *buf, u64 buf_n);

s32 net_nft_init(const struct fws_app *app, const struct fws_conf *conf) {
	struct nft_ctx *nft_ctx = nullptr;
	char *nft_buf = nullptr;
	char *nft_ports_buf = nullptr;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	char name_buf[16] = {0};
	s32 name_cnt = 0;
	while (name_cnt < 5) {
		memset(name_buf, '\0', sizeof(name_buf));
		ret = _name_get(app, name_buf, sizeof(name_buf));
		if (ret == 0) break;
		name_cnt++;
		FAC_OUT(name_cnt == 5, ret, out, server_log_fp, "[err] _name_get(): (name_cnt == 5)\n");
		ret = poll(nullptr, 0, 1000);
		FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] poll(): %s\n", strerror(errno));
	}

	nft_ctx = nft_ctx_new(NFT_CTX_DEFAULT);
	FAC_OUT(!nft_ctx, ret, out, server_log_fp, "[err] nft_ctx_new()\n");

	ret = nft_ctx_buffer_error(nft_ctx);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] nft_ctx_buffer_error()\n");
	const char *nft_init_p = nft_init_fmt;
	if (conf->test_mode) {
		nft_init_p = nft_init_test_fmt;

		static constexpr char nft_ports_fmt[] = "add element inet facows facows_ports { %d, %d };";
		s32 nft_ports_n = snprintf(nullptr, 0, nft_ports_fmt, conf->http_port, conf->https_port);
		FAC_OUT(nft_ports_n < 0 || nft_ports_n > FAC_U16_MAX, ret, out, server_log_fp,
				"[err] snprintf(): (nft_ports_n != [0, U16_MAX])\n");
		nft_ports_buf = calloc((u32)(nft_ports_n+1), 1);
		FAC_OUT(!nft_ports_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
		ret = snprintf(nft_ports_buf, (u32)(nft_ports_n+1), nft_ports_fmt, conf->http_port, conf->https_port);
		FAC_OUT(ret < 0 || ret >= nft_ports_n+1, ret, out, server_log_fp,
				"[err] snprintf(): (ret != [0, %d])\n", nft_ports_n);
		ret = nft_run_cmd_from_buffer(nft_ctx, nft_ports_buf);
		FAC_OUT(ret < 0, ret, out, server_log_fp,
				"[err] nft_run_cmd_from_buffer(): %s\n", nft_ctx_get_error_buffer(nft_ctx));
	}
	s32 n = snprintf(nullptr, 0, nft_init_p, conf->pps_limit, conf->pps_burst, conf->ban_time,
			conf->http_port, conf->https_port, conf->allow_ports, name_buf);
	FAC_OUT(n < 0, ret, out, server_log_fp, "[err] snprintf(): (n < 0)\n");
	nft_buf = calloc((u32)(n+1), 1);
	FAC_OUT(!nft_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
	ret = snprintf(nft_buf, (u32)(n+1), nft_init_p, conf->pps_limit, conf->pps_burst, conf->ban_time,
			conf->http_port, conf->https_port, conf->allow_ports, name_buf);
	FAC_OUT(ret < 0 || ret >= n+1, ret, out, server_log_fp, "[err] snprintf(): (ret != [0, %d])\n", n);
	ret = nft_run_cmd_from_buffer(nft_ctx, nft_buf);
	FAC_OUT(ret < 0, ret, out, server_log_fp,
			"[err] nft_run_cmd_from_buffer(): %s\n", nft_ctx_get_error_buffer(nft_ctx));

	ret = 0;
out:
	FAC_FREE(nft_ctx, nft_ctx_free, nullptr);
	FAC_FREE(nft_ports_buf, free, nullptr);
	FAC_FREE(nft_buf, free, nullptr);
	return ret;
}

s32 net_nft_fini(const struct fws_app *app, const struct fws_conf *conf_p) {
	struct nft_ctx *nft_ctx = nullptr;
	char *nft_ports_buf = nullptr;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	nft_ctx = nft_ctx_new(NFT_CTX_DEFAULT);
	FAC_OUT(!nft_ctx, ret, out, server_log_fp, "[err] nft_ctx_new()\n");

	ret = nft_ctx_buffer_error(nft_ctx);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] nft_ctx_buffer_error()\n");
	static constexpr char nft_fini_str[] = "delete table netdev facows; delete table inet facows;";
	const char *nft_fini_p = nft_fini_str;
	if (conf_p->test_mode) {
		static constexpr char nft_fini_ports_fmt[] = "delete element inet facows facows_ports {%d, %d};";
		static constexpr char nft_fini_test_str[] = "delete table netdev facows_test;"
			"delete table inet facows_test;";
		nft_fini_p = nft_fini_test_str;

		s32 nft_ports_n = snprintf(nullptr, 0, nft_fini_ports_fmt, conf_p->http_port, conf_p->https_port);
		FAC_OUT(nft_ports_n < 0, ret, out, server_log_fp, "[err] snprintf(): nft_ports_n\n");
		nft_ports_buf = calloc((u32)(nft_ports_n+1), 1);
		FAC_OUT(!nft_ports_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
		ret = snprintf(nft_ports_buf, (u32)(nft_ports_n+1), nft_fini_ports_fmt,
				conf_p->http_port, conf_p->https_port);
		FAC_OUT(ret < 0 || ret >= nft_ports_n+1, ret, out, server_log_fp,
				"[err] snprintf(): (ret != [0, %d]\n", nft_ports_n);
		ret = nft_run_cmd_from_buffer(nft_ctx, nft_ports_buf);
		FAC_OUT(ret < 0, ret, out, server_log_fp,
				"[err] nft_run_cmd_from_buffer(): %s\n", nft_ctx_get_error_buffer(nft_ctx));
	}
	ret = nft_run_cmd_from_buffer(nft_ctx, nft_fini_p);
	FAC_OUT(ret < 0, ret, out, server_log_fp,
			"[err] nft_run_cmd_from_buffer(): %s\n", nft_ctx_get_error_buffer(nft_ctx));

	ret = 0;
out:
	FAC_FREE(nft_ctx, nft_ctx_free, nullptr);
	FAC_FREE(nft_ports_buf, free, nullptr);
	return ret;
}

s32 net_nft_dos_ban(const struct fws_app *app, const struct fws_conf *conf_p, struct nft_ctx *nft_ctx,
		const char *ip_buf, u32 ban_time) {
	char *nft_buf = nullptr;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	static constexpr char nft_ban4_fmt[] = "add element netdev facows facows_ban4 {%s timeout %dm}";
	const char *nft_ban4_p = nft_ban4_fmt;
	static constexpr char nft_ban6_fmt[] = "add element netdev facows facows_ban6 {%s timeout %dm}";
	const char *nft_ban6_p = nft_ban6_fmt;
	if (conf_p->test_mode) {
		static constexpr char nft_ban4_test_fmt[] =
			"add element netdev facows_test facows_ban4 {%s timeout %dm}";
		static constexpr char nft_ban6_test_fmt[] =
			"add element netdev facows_test facows_ban6 {%s timeout %dm}";
		nft_ban4_p = nft_ban4_test_fmt;
		nft_ban6_p = nft_ban6_test_fmt;
	}

	static constexpr char ipv4_map_str[] = "::ffff:";
	constexpr u64 ipv4_map_str_len = sizeof(ipv4_map_str) - 1;
	const char *ip_p = ip_buf;
	ret = memcmp(ip_buf, ipv4_map_str, ipv4_map_str_len);
	if (ret == 0) {
		ip_p += ipv4_map_str_len;
		s32 cmd_n = snprintf(nullptr, 0, nft_ban4_p, ip_p, ban_time);
		FAC_OUT(cmd_n < 0, ret, out, server_log_fp, "[err] snprintf(): cmd_n, ipv4\n");
		nft_buf = calloc((u32)(cmd_n+1), 1);
		FAC_OUT(!nft_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
		ret = snprintf(nft_buf, (u32)(cmd_n+1), nft_ban4_p, ip_p, ban_time);
		FAC_OUT(ret < 0 || ret >= cmd_n+1, ret, out, server_log_fp, "[err] snprintf(): ret, ipv4\n");

	} else {
		s32 cmd_n = snprintf(nullptr, 0, nft_ban6_p, ip_p, ban_time);
		FAC_OUT(cmd_n < 0, ret, out, server_log_fp, "[err] snprintf(): cmd_n, ipv6\n");
		nft_buf = calloc((u32)(cmd_n+1), 1);
		FAC_OUT(!nft_buf, ret, out, server_log_fp, "[err] calloc(): %s\n", strerror(errno));
		ret = snprintf(nft_buf, (u32)(cmd_n+1), nft_ban6_p, ip_p, ban_time);
		FAC_OUT(ret < 0 || ret >= cmd_n+1, ret, out, server_log_fp, "[err] snprintf(): ret, ipv6\n");
	}

	ret = nft_ctx_buffer_error(nft_ctx);
	FAC_OUT(ret < 0, ret, out, server_log_fp, "[err] nft_ctx_buffer_error()\n");
	ret = nft_run_cmd_from_buffer(nft_ctx, nft_buf);
	FAC_OUT(ret < 0, ret, out, server_log_fp,
			"[err] nft_run_cmd_from_buffer(): %s\n", nft_ctx_get_error_buffer(nft_ctx));

	ret = 0;
out:
	FAC_FREE(nft_buf, free, nullptr);
	return ret;
}

static s32 _name_get(const struct fws_app *app, char *buf, u64 buf_n) {
	FILE *fp = nullptr;
	char *glp = nullptr;
	s32 ret = -1;
	FILE *server_log_fp = app->server_log_fp;

	static constexpr char route_path[] = "/proc/net/route";
	fp = fopen(route_path, "r");
	FAC_OUT(!fp, ret, out, server_log_fp, "[err] fopen(): %s\n", strerror(errno));

	char dst_buf[16] = {};
	char net_buf[16] = {};
	u64 gln = 0;
	while (true) {
		clearerr(fp);
		s64 glr = getline(&glp, &gln, fp);
		if (glr < 0) {
			ret = ferror(fp);
			FAC_OUT(ret != 0, ret, out, server_log_fp, "[err] getline()\n");
			break;
		}

		ret = sscanf(glp, "%15s %15s", net_buf, dst_buf);
		if (ret == 2) {
			static constexpr char route_dst[] = "00000000";
			ret = memcmp(dst_buf, route_dst, sizeof(route_dst)-1);
			if (ret == 0) {
				ret = snprintf(buf, buf_n, "%s", net_buf);
				FAC_OUT(ret < 0 || (u32)ret >= buf_n, ret, out, server_log_fp, "[err] snprintf()\n");
				break;
			}
		}
	}
	FAC_OUT(buf[0] == '\0', ret, out, server_log_fp, "[err] (buf[0] == '\\0')\n");

	ret = 0;
out:
	FAC_FREE(glp, free, nullptr);
	FAC_FREE(fp, fclose, nullptr);
	return ret;
}
