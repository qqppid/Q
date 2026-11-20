.PHONY: challenge clean lsp

CXX=clang++-23
CXXFLAGS=-std=gnu++17 -O0 -fno-rtti -fno-ident -fno-pie -pthread \
	-fsanitize=alloc-token
LDFLAGS=-static -pthread -Wl,--wrap=free -Wl,-z,norelro \
	-Wl,--build-id=none

challenge: main.cpp
	${CXX} ${CXXFLAGS} $^ ${LDFLAGS} -o $@
	objcopy --remove-section=.comment --remove-section=.note.stapsdt $@

lsp:
	make -C . clean
	bear -- make -C . challenge

clean:
	${RM} challenge compile_commands.json
