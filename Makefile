BUILD_DIR ?= build
BUILD_TYPE ?= Release
CMAKE ?= cmake
DOCKER ?= docker
comma := ,
package_build_root = $(if $(filter ON,$(HCLI_PACKAGE)),build/release,build/packages)
ida_options = $(if $(IDA_SDK),-DIDA_SDK="$(IDA_SDK)") \
              $(if $(IDA_APP),-DIDA_APP="$(IDA_APP)") \
              $(if $(IDA_BIN),-DIDA_BIN="$(IDA_BIN)") \
              $(if $(IDA_PLUGIN_DIR),-DIDA_PLUGIN_DIR="$(IDA_PLUGIN_DIR)")

.PHONY: all configure build install test clean help pkg-linux pkg-linux-x64 pkg-linux-arm64 \
        pkg-windows pkg-windows-x64 pkg-windows-arm64
all: build

configure:
	$(CMAKE) -S . -B "$(BUILD_DIR)" -DCMAKE_BUILD_TYPE="$(BUILD_TYPE)" $(ida_options)

build: configure
	$(CMAKE) --build "$(BUILD_DIR)" --parallel

install: build
	$(CMAKE) --install "$(BUILD_DIR)"

test: build
	ctest --test-dir "$(BUILD_DIR)" --output-on-failure

define linux_package
	$(DOCKER) build --platform $(1) -t ida-feeds-build:$(2) -f docker/linux.Dockerfile docker
	$(DOCKER) run --rm --platform $(1) --user "$$(id -u):$$(id -g)" \
	    --mount "type=bind,source=$(CURDIR),target=/source" \
	    $(if $(IDA_SDK),--mount "type=bind$(comma)source=$$(cd -- "$(IDA_SDK)" && pwd)$(comma)target=/ida-sdk$(comma)readonly") \
	    -w /source ida-feeds-build:$(2) cmake -DPACKAGE_TARGET=linux-$(2) \
	    -DBUILD_ROOT=/source/$(package_build_root) $(if $(IDA_SDK),-DIDA_SDK=/ida-sdk) \
	    $(if $(HCLI_PACKAGE),-DHCLI_PACKAGE=$(HCLI_PACKAGE)) -P cmake/Package.cmake
endef

pkg-linux: pkg-linux-x64 pkg-linux-arm64

pkg-linux-x64:
	$(call linux_package,linux/amd64,x64)

pkg-linux-arm64:
	$(call linux_package,linux/arm64,arm64)

pkg-windows: pkg-windows-x64 pkg-windows-arm64

pkg-windows-x64:
	CMAKE="$(CMAKE)" IDA_SDK="$(IDA_SDK)" WINDOWS_TOOLCHAIN_FILE="$(WINDOWS_TOOLCHAIN_FILE)" \
	    PACKAGE_BUILD_ROOT="$(CURDIR)/$(package_build_root)" \
	    bash scripts/build-windows.sh windows-x64 x86_64-pc-windows-msvc

pkg-windows-arm64:
	CMAKE="$(CMAKE)" IDA_SDK="$(IDA_SDK)" WINDOWS_TOOLCHAIN_FILE="$(WINDOWS_TOOLCHAIN_FILE)" \
	    PACKAGE_BUILD_ROOT="$(CURDIR)/$(package_build_root)" \
	    bash scripts/build-windows.sh windows-arm64 aarch64-pc-windows-msvc

clean:
	@if test -f "$(BUILD_DIR)/CMakeCache.txt"; then $(CMAKE) --build "$(BUILD_DIR)" --target clean; fi

help:
	@$(CMAKE) -E echo "Targets: build install test clean. Defaults: public SDK and matching installed IDA."
	@$(CMAKE) -E echo "Packages: pkg-linux-x64 pkg-linux-arm64 pkg-windows-x64 pkg-windows-arm64."
	@$(CMAKE) -E echo "Overrides: BUILD_DIR BUILD_TYPE IDA_SDK IDA_APP IDA_BIN IDA_PLUGIN_DIR"
