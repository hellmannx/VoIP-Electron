CC ?= cc
UNAME_S := $(shell uname -s)

CFLAGS := -Wall -Wextra -O2 -std=c11 -Icommon -Iengine
LDFLAGS := -lpthread -lm

ifeq ($(UNAME_S),Linux)
    AUDIO_SRC := engine/audio_alsa.c
    CFLAGS += -D_POSIX_C_SOURCE=200809L
    LDFLAGS += -lasound -lopus -lcrypto
else ifeq ($(UNAME_S),Darwin)
    AUDIO_SRC := engine/audio_coreaudio.c
    OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null || echo /opt/homebrew/opt/openssl@3)
    OPUS_PREFIX    ?= $(shell brew --prefix opus 2>/dev/null || echo /opt/homebrew/opt/opus)
    CFLAGS += -I$(OPENSSL_PREFIX)/include -I$(OPUS_PREFIX)/include
    LDFLAGS += -L$(OPENSSL_PREFIX)/lib -L$(OPUS_PREFIX)/lib -lopus -lcrypto \
               -framework AudioToolbox -framework CoreFoundation
endif

BUILD_DIR := build
SERVER_BIN := $(BUILD_DIR)/voip_server
ENGINE_BIN := $(BUILD_DIR)/voip_engine
TEST_BIN   := $(BUILD_DIR)/test_rtp_srtp

ENGINE_OBJS := $(BUILD_DIR)/rtp.o \
               $(BUILD_DIR)/srtp.o \
               $(BUILD_DIR)/codec_opus.o \
               $(BUILD_DIR)/audio.o \
               $(BUILD_DIR)/audio_tone.o \
               $(BUILD_DIR)/audio_platform.o

.PHONY: all clean test

all: $(SERVER_BIN) $(ENGINE_BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(SERVER_BIN): server/voip_server.c common/protocol.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) server/voip_server.c -o $(SERVER_BIN)

$(BUILD_DIR)/rtp.o: engine/rtp.c engine/rtp.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c engine/rtp.c -o $@

$(BUILD_DIR)/srtp.o: engine/srtp.c engine/srtp.h engine/rtp.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c engine/srtp.c -o $@

$(BUILD_DIR)/codec_opus.o: engine/codec_opus.c engine/codec_opus.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c engine/codec_opus.c -o $@

$(BUILD_DIR)/audio.o: engine/audio.c engine/audio.h engine/audio_impl.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c engine/audio.c -o $@

$(BUILD_DIR)/audio_tone.o: engine/audio_tone.c engine/audio.h engine/audio_impl.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c engine/audio_tone.c -o $@

$(BUILD_DIR)/audio_platform.o: $(AUDIO_SRC) engine/audio.h engine/audio_impl.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $(AUDIO_SRC) -o $@

$(ENGINE_BIN): engine/voip_engine.c $(ENGINE_OBJS) common/protocol.h engine/json_mini.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) engine/voip_engine.c $(ENGINE_OBJS) -o $(ENGINE_BIN) $(LDFLAGS)

$(TEST_BIN): tests/test_rtp_srtp.c $(BUILD_DIR)/rtp.o $(BUILD_DIR)/srtp.o $(BUILD_DIR)/codec_opus.o | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_rtp_srtp.c $(BUILD_DIR)/rtp.o $(BUILD_DIR)/srtp.o $(BUILD_DIR)/codec_opus.o -o $(TEST_BIN) $(LDFLAGS)

test: all $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf $(BUILD_DIR)
