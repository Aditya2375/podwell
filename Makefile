CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
SRC := main cli util spec seccomp cgroup state ns
OBJ := $(addprefix build/obj/,$(addsuffix .o,$(filter-out main,$(SRC))))

.PHONY: all fixture test test-unit test-isolation test-isolation-sudo spec-json clean

all: build/podwell build/payload fixture

build/obj:
	mkdir -p build/obj

build/obj/%.o: src/%.c src/podwell.h | build/obj
	$(CC) $(CFLAGS) -c $< -o $@

build/podwell: src/main.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ src/main.c $(OBJ)

build/payload: tests/payload.c
	$(CC) $(CFLAGS) -static -o $@ tests/payload.c

fixture: build/payload
	mkdir -p build/rootfs/bin build/rootfs/etc
	cp build/payload build/rootfs/bin/payload
	printf 'root:x:0:0:root:/root:/bin/sh\n' > build/rootfs/etc/passwd

test: test-unit

test-unit: build/unit
	./build/unit

build/unit: tests/unit.c $(OBJ)
	$(CC) $(CFLAGS) -o $@ tests/unit.c $(OBJ)

test-isolation: build/podwell fixture
	./tests/isolation.sh

test-isolation-sudo: build/podwell fixture
	./tests/isolation.sh --sudo

spec-json: build/podwell
	./build/podwell spec --json > docs/spec.json

clean:
	rm -rf build

spec-js: build/podwell
	printf '// Generated from `podwell spec --json` (make spec-js). Do not edit by hand.\nexport const SPEC = ' > docs/spec.js
	./build/podwell spec --json >> docs/spec.js
	printf ';\n' >> docs/spec.js

transcript-js: build/podwell fixture
	{ ./build/podwell run --rootfs "$$PWD/build/rootfs" --hostname pw-test-host --no-net --env PWTEST=kolkata-22 --workdir /etc -- /bin/payload report; echo "rc=$$?"; ./build/podwell run --rootfs "$$PWD/build/rootfs" -- /bin/payload exit42; echo "rc=$$?"; } > build/run-transcript.txt 2>&1
	printf '// Generated from the recorded run (make transcript-js). Do not edit by hand.\nexport const TRANSCRIPT = ' > docs/transcript.js
	python3 -c 'import json,sys; print(json.dumps(open("build/run-transcript.txt").read()), end="")' >> docs/transcript.js
	printf ';\n' >> docs/transcript.js
