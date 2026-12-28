# Build directo de libdrmrt con la configuración por defecto (src/drmrt_gen.h).
# Para una librería configurada desde tu drm.yaml, usa `drm genlib` en su lugar.
CC   ?= gcc
STUB := ../drmforge/stub
CFLAGS := -O2 -fPIC -ffunction-sections -fdata-sections \
          -Isrc -I$(STUB) -Iinclude
OBJS := build/drmrt.o build/antidebug.o build/sha256.o \
        build/drmf_common.o build/drmf_log.o

all: libdrmrt.a

build:
	mkdir -p build

build/drmrt.o: src/drmrt.c | build
	$(CC) -c $(CFLAGS) $< -o $@

build/%.o: $(STUB)/%.c | build
	$(CC) -c $(CFLAGS) $< -o $@

libdrmrt.a: $(OBJS)
	ar rcs $@ $(OBJS)
	@echo "libdrmrt.a listo. Enlaza con -Wl,--whole-archive -ldrmrt -Wl,--no-whole-archive -lpthread"

clean:
	rm -rf build libdrmrt.a

.PHONY: all clean
