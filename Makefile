# Build all PoolParty BOFs for bof-poolparty.
# Requires: x86_64-w64-mingw32-gcc (MinGW-w64)
#
# Upstream: https://github.com/SafeBreach-Labs/PoolParty (BSD-3-Clause)
# The upstream is a C++ console app; the .c files here are Empire BOF ports
# taken from Empire-Sponsors PR 1530 and adapted to the Cobalt Strike BOF
# API (beacon.h). All eight share one build recipe.

CC_x64 := x86_64-w64-mingw32-gcc
CC_x86 := i686-w64-mingw32-gcc
OUTBASE := pack/module_source/bof
SRC := src/poolparty
CFLAGS_BOF := -c -masm=intel -Wall -Wno-multichar -DBOF -I $(SRC)

VARIANTS := 1 2 3 4 5 6 7 8

.PHONY: all clean list $(addprefix poolparty_v,$(VARIANTS))

all: $(addprefix poolparty_v,$(VARIANTS))
	@echo "Done. All PoolParty BOFs built."

define POOLPARTY_RULE
poolparty_v$(1):
	@echo "Building poolparty_v$(1)"
	@mkdir -p $(OUTBASE)/management/poolparty_v$(1)
	$(CC_x64) $(CFLAGS_BOF) \
		$(SRC)/poolparty_v$(1).c \
		-o $(OUTBASE)/management/poolparty_v$(1)/poolparty_v$(1).x64.o
endef
$(foreach v,$(VARIANTS),$(eval $(call POOLPARTY_RULE,$(v))))

clean:
	find $(OUTBASE) -name '*.o' -delete

list:
	@for d in $(SRC)/poolparty_v*.c; do basename $$d .c; done
