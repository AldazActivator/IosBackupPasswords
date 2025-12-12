TARGET = AldazDevPET
CC = clang
SDK_VERSION = MacOSX.sdk
SDK_PATH = /Library/Developer/CommandLineTools/SDKs/$(SDK_VERSION)

SQLITE_VERSION = 3480000
SQLITE_DIR = sqlite-amalgamation-$(SQLITE_VERSION)
SQLITE_URL = https://www.sqlite.org/2024/sqlite-amalgamation-$(SQLITE_VERSION).zip

sqlite:
	@echo "📥 Compilando SQLite como binario universal..."
	@if [ ! -f sqlite-amalgamation-$(SQLITE_VERSION).zip ]; then \
		echo "Error: sqlite-amalgamation-$(SQLITE_VERSION).zip no encontrado"; \
		exit 1; \
	fi
	@if [ ! -d "$(SQLITE_DIR)" ]; then unzip sqlite-amalgamation-$(SQLITE_VERSION).zip || { echo "Error al descomprimir"; exit 1; }; fi
	@cd $(SQLITE_DIR) && gcc -arch arm64 -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -c sqlite3.c -o sqlite3_arm64.o
	@cd $(SQLITE_DIR) && gcc -arch x86_64 -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -c sqlite3.c -o sqlite3_x86_64.o
	@cd $(SQLITE_DIR) && libtool -static -o libsqlite3.a sqlite3_arm64.o sqlite3_x86_64.o
	@echo "✅ SQLite compilado como binario universal."

SQLITE_LIB = $(SQLITE_DIR)/libsqlite3.a
SQLITE_INCLUDE = $(SQLITE_DIR)

CFLAGS_ARM64 = -Wall -Wextra -O2 -g -ObjC -fobjc-arc -arch arm64 \
               -isysroot $(SDK_PATH) \
               -F$(SDK_PATH)/System/Library/Frameworks \
               -I$(SQLITE_INCLUDE) \
               -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5

CFLAGS_X86_64 = -Wall -Wextra -O2 -g -ObjC -fobjc-arc -arch x86_64 \
                -isysroot $(SDK_PATH) \
                -F$(SDK_PATH)/System/Library/Frameworks \
                -I$(SQLITE_INCLUDE) \
                -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5

LIBS = $(SQLITE_LIB)
FRAMEWORKS = -framework Foundation -framework Security -framework IOKit -framework CFNetwork

SRCS = main.m \
       ClassKey.m \
       DBFile.m \
       IosBackupClient.m \
       KeyBag.m \
       ASN1Decoder.m \
       UID.m

OBJS_ARM64 = $(SRCS:.m=_arm64.o)
OBJS_X86_64 = $(SRCS:.m=_x86_64.o)

all: sqlite AldazDevPET sign verify_permissions

$(OBJS_ARM64): %_arm64.o: %.m
	$(CC) $(CFLAGS_ARM64) -c $< -o $@

AldazDevPET_arm64: $(OBJS_ARM64)
	$(CC) $(CFLAGS_ARM64) -o AldazDevPET_arm64 $(OBJS_ARM64) $(LIBS) $(FRAMEWORKS)
	@echo "✅ Compilación completada para arm64."

$(OBJS_X86_64): %_x86_64.o: %.m
	$(CC) $(CFLAGS_X86_64) -c $< -o $@

AldazDevPET_x86_64: $(OBJS_X86_64)
	$(CC) $(CFLAGS_X86_64) -o AldazDevPET_x86_64 $(OBJS_X86_64) $(LIBS) $(FRAMEWORKS)
	@echo "✅ Compilación completada para x86_64."

AldazDevPET: AldazDevPET_arm64 AldazDevPET_x86_64
	lipo -create -output AldazDevPET AldazDevPET_arm64 AldazDevPET_x86_64
	@echo "✅ Binario universal creado: $(TARGET)"

sign: AldazDevPET
	@echo "🔒 Firmando binario con ldid..."
	@ldid -S$(ENTITLEMENTS) AldazDevPET || { echo "Error al firmar el binario"; exit 1; }
	@chmod +x AldazDevPET
	@echo "✅ Binario firmado con permisos extendidos."

verify_permissions:
	@echo "🔍 Verificando permisos del binario..."
	@codesign -dvv ./AldazDevPET || { echo "Error al verificar la firma"; exit 1; }
	@echo "✅ Verificación completada."

clean:
	rm -f $(OBJS_ARM64) $(OBJS_X86_64) AldazDevPET_arm64 AldazDevPET_x86_64 AldazDevPET $(ENTITLEMENTS)
	@rm -rf $(SQLITE_DIR)
	@echo "🤍 Archivos eliminados."
