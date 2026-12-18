# SPDX-License-Identifier: GPL-2.0
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build

# Build with the compiler the kernel was built with (e.g. gcc-15 on siduction
# while the default gcc is newer), if it is installed.
KCC := $(firstword $(shell sed -n 's/^CONFIG_CC_VERSION_TEXT="\([^ ]*\).*/\1/p' $(KDIR)/.config 2>/dev/null))
ifneq ($(KCC),)
ifneq ($(shell command -v $(KCC) 2>/dev/null),)
CC := $(KCC)
endif
endif

all: modules

modules:
	$(MAKE) -C $(KDIR) M=$(CURDIR) CC=$(CC) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -rf rust-build

.PHONY: all modules clean
