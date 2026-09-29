# SPDX-License-Identifier: GPL-2.0-only
.RECIPEPREFIX := >

CC = gcc
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Werror

KERNEL_SRC ?= ../linux-5.4
PREFIX ?= /usr/local

TARGET := contactmanager
SOURCES := contact_manager.c xs_netlink.c xs_store.c
HEADERS := xs_netlink.h xs_store.h
UAPI := .uapi/linux/seg6_xs.h

.PHONY: all install clean

all: $(TARGET)

# Copy only the custom header; keep using system standard headers.
$(UAPI): $(KERNEL_SRC)/include/uapi/linux/seg6_xs.h Makefile
>install -D -m 0644 "$<" "$@"

$(TARGET): $(SOURCES) $(HEADERS) $(UAPI) Makefile
>$(CC) -I.uapi $(CPPFLAGS) $(CFLAGS) $(SOURCES) $(LDFLAGS) $(LDLIBS) -o "$@"

install: $(TARGET)
>install -D -m 0755 "$(TARGET)" "$(DESTDIR)$(PREFIX)/sbin/$(TARGET)"

clean:
>rm -f "$(TARGET)" "$(UAPI)"