CC ?= gcc
CFLAGS_BASE := -std=c11 -Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L -Iinclude -O1 -g
CFLAGS_ASAN := $(CFLAGS_BASE) -fsanitize=address,undefined -fno-omit-frame-pointer
CFLAGS_TSAN := $(CFLAGS_BASE) -fsanitize=thread -fno-omit-frame-pointer
LDFLAGS_PTHREAD := -pthread

BUILD_DIR := build
BIN_PLAIN := $(BUILD_DIR)/plain
BIN_ASAN  := $(BUILD_DIR)/asan
BIN_TSAN  := $(BUILD_DIR)/tsan

MODULES := calculator text_editor shell memory_allocator http_server arkhe_hog_perceptron arkhe_hog_cli

.PHONY: all clean test test-plain test-asan test-tsan test-valgrind check-headers

all: test-asan test-tsan

$(BIN_PLAIN) $(BIN_ASAN) $(BIN_TSAN):
	mkdir -p $@

# Verificação sintática isolada dos contratos públicos (Commit 1)
check-headers:
	@for h in include/*.h; do \
		echo "[CHECK HEADER] $$h"; \
		$(CC) $(CFLAGS_BASE) -x c -fsyntax-only "$$h" || exit 1; \
	done

# Build padrão (sem sanitizers, ideal para Valgrind)
$(BIN_PLAIN)/test_calculator: src/calculator.c tests/test_calculator.c include/calculator.h tests/test_framework.h | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) src/calculator.c tests/test_calculator.c -o $@

$(BIN_PLAIN)/test_text_editor: src/text_editor.c tests/test_text_editor.c include/text_editor.h tests/test_framework.h | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) src/text_editor.c tests/test_text_editor.c -o $@

$(BIN_PLAIN)/test_shell: src/shell.c tests/test_shell.c include/shell.h tests/test_framework.h | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) src/shell.c tests/test_shell.c -o $@

$(BIN_PLAIN)/test_memory_allocator: src/memory_allocator.c tests/test_memory_allocator.c include/memory_allocator.h tests/test_framework.h | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) src/memory_allocator.c tests/test_memory_allocator.c -o $@

$(BIN_PLAIN)/test_http_server: src/http_server.c tests/test_http_server.c include/http_server.h tests/test_framework.h | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) src/http_server.c tests/test_http_server.c $(LDFLAGS_PTHREAD) -o $@

$(BIN_PLAIN)/test_arkhe_hog_perceptron: src/arkhe_hog_perceptron.c tests/test_arkhe_hog_perceptron.c include/arkhe_hog_perceptron.h tests/test_framework.h | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) src/arkhe_hog_perceptron.c tests/test_arkhe_hog_perceptron.c -o $@

# Driver CLI separado do núcleo puro (exit 0=nominal, 2=OFF_NOMINAL_DEFER, 1=erro fail-closed)
$(BIN_PLAIN)/arkhe_hog_cli: src/arkhe_hog_perceptron.c src/arkhe_hog_cli.c include/arkhe_hog_perceptron.h | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) src/arkhe_hog_perceptron.c src/arkhe_hog_cli.c -o $@

$(BIN_PLAIN)/test_arkhe_hog_cli: tests/test_arkhe_hog_cli.c include/arkhe_hog_perceptron.h tests/test_framework.h $(BIN_PLAIN)/arkhe_hog_cli | $(BIN_PLAIN)
	$(CC) $(CFLAGS_BASE) -DARKHE_HOG_CLI_BIN=\"./$(BIN_PLAIN)/arkhe_hog_cli\" tests/test_arkhe_hog_cli.c -o $@

# Build com ASan + UBSan
$(BIN_ASAN)/test_calculator: src/calculator.c tests/test_calculator.c include/calculator.h tests/test_framework.h | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) src/calculator.c tests/test_calculator.c -o $@

$(BIN_ASAN)/test_text_editor: src/text_editor.c tests/test_text_editor.c include/text_editor.h tests/test_framework.h | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) src/text_editor.c tests/test_text_editor.c -o $@

$(BIN_ASAN)/test_shell: src/shell.c tests/test_shell.c include/shell.h tests/test_framework.h | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) src/shell.c tests/test_shell.c -o $@

$(BIN_ASAN)/test_memory_allocator: src/memory_allocator.c tests/test_memory_allocator.c include/memory_allocator.h tests/test_framework.h | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) src/memory_allocator.c tests/test_memory_allocator.c -o $@

$(BIN_ASAN)/test_http_server: src/http_server.c tests/test_http_server.c include/http_server.h tests/test_framework.h | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) src/http_server.c tests/test_http_server.c $(LDFLAGS_PTHREAD) -o $@

$(BIN_ASAN)/test_arkhe_hog_perceptron: src/arkhe_hog_perceptron.c tests/test_arkhe_hog_perceptron.c include/arkhe_hog_perceptron.h tests/test_framework.h | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) src/arkhe_hog_perceptron.c tests/test_arkhe_hog_perceptron.c -o $@

$(BIN_ASAN)/arkhe_hog_cli: src/arkhe_hog_perceptron.c src/arkhe_hog_cli.c include/arkhe_hog_perceptron.h | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) src/arkhe_hog_perceptron.c src/arkhe_hog_cli.c -o $@

$(BIN_ASAN)/test_arkhe_hog_cli: tests/test_arkhe_hog_cli.c include/arkhe_hog_perceptron.h tests/test_framework.h $(BIN_ASAN)/arkhe_hog_cli | $(BIN_ASAN)
	$(CC) $(CFLAGS_ASAN) -DARKHE_HOG_CLI_BIN=\"./$(BIN_ASAN)/arkhe_hog_cli\" tests/test_arkhe_hog_cli.c -o $@

# Build com TSan para servidor HTTP concorrente e driver CLI
$(BIN_TSAN)/test_http_server: src/http_server.c tests/test_http_server.c include/http_server.h tests/test_framework.h | $(BIN_TSAN)
	$(CC) $(CFLAGS_TSAN) src/http_server.c tests/test_http_server.c $(LDFLAGS_PTHREAD) -o $@

$(BIN_TSAN)/arkhe_hog_cli: src/arkhe_hog_perceptron.c src/arkhe_hog_cli.c include/arkhe_hog_perceptron.h | $(BIN_TSAN)
	$(CC) $(CFLAGS_TSAN) src/arkhe_hog_perceptron.c src/arkhe_hog_cli.c -o $@

$(BIN_TSAN)/test_arkhe_hog_cli: tests/test_arkhe_hog_cli.c include/arkhe_hog_perceptron.h tests/test_framework.h $(BIN_TSAN)/arkhe_hog_cli | $(BIN_TSAN)
	$(CC) $(CFLAGS_TSAN) -DARKHE_HOG_CLI_BIN=\"./$(BIN_TSAN)/arkhe_hog_cli\" tests/test_arkhe_hog_cli.c -o $@

test-plain: $(addprefix $(BIN_PLAIN)/test_,$(MODULES))
	@for m in $(MODULES); do \
		echo "=== [PLAIN] test_$$m ==="; \
		./$(BIN_PLAIN)/test_$$m || exit 1; \
	done

test-asan: $(addprefix $(BIN_ASAN)/test_,$(MODULES))
	@for m in $(MODULES); do \
		echo "=== [ASAN+UBSAN] test_$$m ==="; \
		./$(BIN_ASAN)/test_$$m || exit 1; \
	done

test-tsan: $(BIN_TSAN)/test_http_server $(BIN_TSAN)/test_arkhe_hog_cli
	@echo "=== [TSAN] test_http_server ==="
	./$(BIN_TSAN)/test_http_server
	@echo "=== [TSAN] test_arkhe_hog_cli ==="
	./$(BIN_TSAN)/test_arkhe_hog_cli

test-valgrind: $(addprefix $(BIN_PLAIN)/test_,$(MODULES))
	@for m in $(MODULES); do \
		echo "=== [VALGRIND] test_$$m ==="; \
		if [ "$$m" = "arkhe_hog_cli" ]; then \
			valgrind --leak-check=full --show-leak-kinds=all --trace-children=yes --error-exitcode=99 ./$(BIN_PLAIN)/test_$$m || exit 1; \
		else \
			valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./$(BIN_PLAIN)/test_$$m || exit 1; \
		fi; \
	done

test: test-asan test-tsan

clean:
	rm -rf $(BUILD_DIR)
