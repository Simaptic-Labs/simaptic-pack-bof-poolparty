# Build all BOFs for bof-poolparty.
# Requires: x86_64-w64-mingw32-gcc, i686-w64-mingw32-gcc (MinGW-w64)

CC_x64 := x86_64-w64-mingw32-gcc
CC_x86 := i686-w64-mingw32-gcc
OUTBASE := pack/module_source/bof

.PHONY: all clean list

all:
	@echo "Done."

clean:
	find $(OUTBASE) -name '*.o' -delete

list:
	@for d in src/*/; do echo $$(basename $$d); done
