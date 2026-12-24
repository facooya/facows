# Maintained by Facooya and Fanone Facooya, 2026

CC = gcc
CFLAGS_C2O = -Wall -Wextra -Werror -Wconversion -Wsign-conversion -Wcast-qual -Wcast-align=strict \
	-Wshadow -Wundef -Wstrict-prototypes -Wmissing-prototypes -Wpedantic -Wnull-dereference \
	-Wswitch-enum -Wswitch-default -Wvla -Wduplicated-cond -Wduplicated-branches -Wlogical-op \
	-O2 -g -fstack-protector-all -fsanitize=address,undefined -std=c23 -D_GNU_SOURCE
CFLAGS_O2B = -g -fstack-protector-all -fsanitize=address,undefined
#CFLAGS_C2O = -Wall -Wextra -Werror -Wsign-conversion -O0 -g -std=c23 -D_GNU_SOURCE
#CFLAGS_O2B = -g

SRCS = \
src/facows.c \
src/fws.c \
\
src/util.c \
src/fws_util.c \
\
src/net.c \
src/net_80.c \
src/net_443.c \
src/net_http.c \
src/net_nft.c \
\
src/file.c \
src/file_conf.c

OBJS = $(SRCS:%.c=build/%.o)
DEPS = $(OBJS:.o=.d)

all: build/facows

build/facows: $(OBJS)
	$(CC) $(CFLAGS_O2B) -o $@ $^ -lssl -lcrypto -lnftables

build/%.o: %.c | build/
	mkdir -p $(dir $@)
	$(CC) $(CFLAGS_C2O) -MMD -MP -Isrc -Iinclude -c $< -o $@

build/:
	mkdir -p $@

install:
	mkdir -p /var/log/facows
	mkdir -p /etc/facows
	mkdir -p /usr/share/facows

	cp build/facows /usr/local/bin/
	cp etc/facows /etc/logrotate.d/

	cp etc/facows.service /etc/systemd/system/
	systemctl daemon-reload

	if [ -f /etc/facows/facows.conf ]; \
		then cp etc/facows.conf /etc/facows/facows.conf.dist; \
		else cp etc/facows.conf /etc/facows/; fi

	if [ -f /usr/share/facows/error_page.html ]; \
		then cp share/error_page.html /usr/share/facows/error_page.html.dist; \
		else cp share/error_page.html /usr/share/facows/; fi

-include $(DEPS)

uninstall:
	systemctl stop facows
	systemctl disable facows
	rm /etc/systemd/system/facows.service
	systemctl daemon-reload

	rm /usr/local/bin/facows
	rm /etc/logrotate.d/facows
	rm -r /var/log/facows
	rm -r /etc/facows/
	rm -r /usr/share/facows/

clean:
	find build/ -name "*.o" -delete
	find build/ -name "*.d" -delete
	find build/ -name "facows" -delete
	find build/ -type d -empty -delete
