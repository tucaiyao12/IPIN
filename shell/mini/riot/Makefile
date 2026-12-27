APPLICATION = ipin-mini-m3
BOARD ?= iotlab-m3
RIOTBASE ?= $(HOME)/RIOT

# mini + core sources live in ~/ipin-mini on the FIT frontend
IPIN = $(HOME)/ipin-mini
SRC += main.c
SRC += $(IPIN)/shell/mini/ipin_mini.c
SRC += $(IPIN)/core/ipin_core.c $(IPIN)/core/ipin_proto.c $(IPIN)/core/ipin_cap.c
SRC += $(IPIN)/core/fe.c $(IPIN)/core/ge.c $(IPIN)/core/sc.c $(IPIN)/core/sha512.c
SRC += $(IPIN)/core/verify.c $(IPIN)/core/sign.c $(IPIN)/core/keypair.c
SRC += $(IPIN)/core/add_scalar.c $(IPIN)/core/key_exchange.c
INCLUDES += -I$(IPIN)/shell/mini -I$(IPIN)/core
CFLAGS += -DIPIN_SMALL -Os -Wno-error=type-limits -Wno-error=unused-parameter
CFLAGS += -DTHREAD_STACKSIZE_MAIN=8192

USEMODULE += xtimer
USEMODULE += printf_float
QUIET ?= 1
include $(RIOTBASE)/Makefile.include
