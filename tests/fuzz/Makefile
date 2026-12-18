# Differential fuzzer (needs a host CPU with SSE4.2) -- 64-bit and 32-bit builds.
R := ../../rust
all: fuzz64 fuzz32
$(R)/target/x86_64-unknown-linux-gnu/release/libslopemu.a: $(wildcard $(R)/src/*.rs)
	cd $(R) && cargo build --release --target x86_64-unknown-linux-gnu
$(R)/target/i686-unknown-linux-gnu/release/libslopemu.a: $(wildcard $(R)/src/*.rs)
	cd $(R) && cargo build --release --target i686-unknown-linux-gnu
fuzz64: fuzz.c $(R)/target/x86_64-unknown-linux-gnu/release/libslopemu.a
	$(CC) -O2 -g -Wall -static -o $@ $^
fuzz32: fuzz.c $(R)/target/i686-unknown-linux-gnu/release/libslopemu.a
	$(CC) -m32 -msse2 -mfpmath=sse -O2 -g -Wall -static -o $@ $^
clean:
	rm -f fuzz64 fuzz32
