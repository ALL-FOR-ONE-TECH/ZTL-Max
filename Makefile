# ZTL Cross-Platform Build System
# Supports: Windows, Linux, macOS for x86_64, i686, ARM64

.PHONY: all clean install-targets help
.PHONY: windows windows-x64 windows-x86 windows-arm64
.PHONY: linux linux-x64 linux-x86 linux-arm64 linux-armv7
.PHONY: macos macos-x64 macos-arm64 macos-universal

# Output directory
BUILD_DIR := target/release-builds
CARGO := cargo

# Default target
all: help

help:
	@echo "╔══════════════════════════════════════════════════════════════════╗"
	@echo "║              ZTL Cross-Platform Build System                      ║"
	@echo "╠══════════════════════════════════════════════════════════════════╣"
	@echo "║                                                                   ║"
	@echo "║  WINDOWS BUILDS:                                                  ║"
	@echo "║    make windows-x64     - Windows 64-bit (x86_64)                ║"
	@echo "║    make windows-x86     - Windows 32-bit (i686)                  ║"
	@echo "║    make windows-arm64   - Windows ARM64                          ║"
	@echo "║    make windows         - All Windows targets                    ║"
	@echo "║                                                                   ║"
	@echo "║  LINUX BUILDS:                                                    ║"
	@echo "║    make linux-x64       - Linux 64-bit (x86_64)                  ║"
	@echo "║    make linux-x86       - Linux 32-bit (i686)                    ║"
	@echo "║    make linux-arm64     - Linux ARM64 (aarch64)                  ║"
	@echo "║    make linux-armv7     - Linux ARMv7 (Raspberry Pi)             ║"
	@echo "║    make linux           - All Linux targets                      ║"
	@echo "║                                                                   ║"
	@echo "║  MACOS BUILDS:                                                    ║"
	@echo "║    make macos-x64       - macOS Intel (x86_64)                   ║"
	@echo "║    make macos-arm64     - macOS Apple Silicon (M1/M2/M3)         ║"
	@echo "║    make macos-universal - macOS Universal (both archs)           ║"
	@echo "║    make macos           - All macOS targets                      ║"
	@echo "║                                                                   ║"
	@echo "║  UTILITIES:                                                       ║"
	@echo "║    make install-targets - Install all Rust cross-compile targets ║"
	@echo "║    make clean           - Clean all build artifacts              ║"
	@echo "║    make all-platforms   - Build for ALL platforms                ║"
	@echo "║                                                                   ║"
	@echo "╚══════════════════════════════════════════════════════════════════╝"

# Install all cross-compilation targets
install-targets:
	@echo "📦 Installing Rust cross-compilation targets..."
	rustup target add x86_64-pc-windows-msvc
	rustup target add x86_64-pc-windows-gnu
	rustup target add i686-pc-windows-msvc
	rustup target add i686-pc-windows-gnu
	rustup target add aarch64-pc-windows-msvc
	rustup target add x86_64-unknown-linux-gnu
	rustup target add x86_64-unknown-linux-musl
	rustup target add i686-unknown-linux-gnu
	rustup target add aarch64-unknown-linux-gnu
	rustup target add aarch64-unknown-linux-musl
	rustup target add armv7-unknown-linux-gnueabihf
	rustup target add x86_64-apple-darwin
	rustup target add aarch64-apple-darwin
	@echo "✅ All targets installed!"

# Create output directory
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

#═══════════════════════════════════════════════════════════════════════════════
# WINDOWS BUILDS
#═══════════════════════════════════════════════════════════════════════════════

windows: windows-x64 windows-x86 windows-arm64

windows-x64: $(BUILD_DIR)
	@echo "🔨 Building Windows x86_64 (MSVC)..."
	$(CARGO) build --release --target x86_64-pc-windows-msvc
	cp target/x86_64-pc-windows-msvc/release/ztl.exe $(BUILD_DIR)/ztl-windows-x64.exe
	@echo "✅ Windows x64 build complete: $(BUILD_DIR)/ztl-windows-x64.exe"

windows-x64-gnu: $(BUILD_DIR)
	@echo "🔨 Building Windows x86_64 (MinGW/GNU)..."
	$(CARGO) build --release --target x86_64-pc-windows-gnu
	cp target/x86_64-pc-windows-gnu/release/ztl.exe $(BUILD_DIR)/ztl-windows-x64-gnu.exe
	@echo "✅ Windows x64 GNU build complete: $(BUILD_DIR)/ztl-windows-x64-gnu.exe"

windows-x86: $(BUILD_DIR)
	@echo "🔨 Building Windows i686 (32-bit)..."
	$(CARGO) build --release --target i686-pc-windows-msvc
	cp target/i686-pc-windows-msvc/release/ztl.exe $(BUILD_DIR)/ztl-windows-x86.exe
	@echo "✅ Windows x86 build complete: $(BUILD_DIR)/ztl-windows-x86.exe"

windows-arm64: $(BUILD_DIR)
	@echo "🔨 Building Windows ARM64..."
	$(CARGO) build --release --target aarch64-pc-windows-msvc
	cp target/aarch64-pc-windows-msvc/release/ztl.exe $(BUILD_DIR)/ztl-windows-arm64.exe
	@echo "✅ Windows ARM64 build complete: $(BUILD_DIR)/ztl-windows-arm64.exe"

#═══════════════════════════════════════════════════════════════════════════════
# LINUX BUILDS
#═══════════════════════════════════════════════════════════════════════════════

linux: linux-x64 linux-x86 linux-arm64 linux-armv7

linux-x64: $(BUILD_DIR)
	@echo "🔨 Building Linux x86_64..."
	$(CARGO) build --release --target x86_64-unknown-linux-gnu
	cp target/x86_64-unknown-linux-gnu/release/ztl $(BUILD_DIR)/ztl-linux-x64
	@echo "✅ Linux x64 build complete: $(BUILD_DIR)/ztl-linux-x64"

linux-x64-musl: $(BUILD_DIR)
	@echo "🔨 Building Linux x86_64 (static/musl)..."
	$(CARGO) build --release --target x86_64-unknown-linux-musl
	cp target/x86_64-unknown-linux-musl/release/ztl $(BUILD_DIR)/ztl-linux-x64-static
	@echo "✅ Linux x64 static build complete: $(BUILD_DIR)/ztl-linux-x64-static"

linux-x86: $(BUILD_DIR)
	@echo "🔨 Building Linux i686 (32-bit)..."
	$(CARGO) build --release --target i686-unknown-linux-gnu
	cp target/i686-unknown-linux-gnu/release/ztl $(BUILD_DIR)/ztl-linux-x86
	@echo "✅ Linux x86 build complete: $(BUILD_DIR)/ztl-linux-x86"

linux-arm64: $(BUILD_DIR)
	@echo "🔨 Building Linux ARM64 (aarch64)..."
	$(CARGO) build --release --target aarch64-unknown-linux-gnu
	cp target/aarch64-unknown-linux-gnu/release/ztl $(BUILD_DIR)/ztl-linux-arm64
	@echo "✅ Linux ARM64 build complete: $(BUILD_DIR)/ztl-linux-arm64"

linux-arm64-musl: $(BUILD_DIR)
	@echo "🔨 Building Linux ARM64 (static/musl)..."
	$(CARGO) build --release --target aarch64-unknown-linux-musl
	cp target/aarch64-unknown-linux-musl/release/ztl $(BUILD_DIR)/ztl-linux-arm64-static
	@echo "✅ Linux ARM64 static build complete: $(BUILD_DIR)/ztl-linux-arm64-static"

linux-armv7: $(BUILD_DIR)
	@echo "🔨 Building Linux ARMv7 (Raspberry Pi)..."
	$(CARGO) build --release --target armv7-unknown-linux-gnueabihf
	cp target/armv7-unknown-linux-gnueabihf/release/ztl $(BUILD_DIR)/ztl-linux-armv7
	@echo "✅ Linux ARMv7 build complete: $(BUILD_DIR)/ztl-linux-armv7"

#═══════════════════════════════════════════════════════════════════════════════
# MACOS BUILDS
#═══════════════════════════════════════════════════════════════════════════════

macos: macos-x64 macos-arm64

macos-x64: $(BUILD_DIR)
	@echo "🔨 Building macOS x86_64 (Intel)..."
	$(CARGO) build --release --target x86_64-apple-darwin
	cp target/x86_64-apple-darwin/release/ztl $(BUILD_DIR)/ztl-macos-x64
	@echo "✅ macOS x64 build complete: $(BUILD_DIR)/ztl-macos-x64"

macos-arm64: $(BUILD_DIR)
	@echo "🔨 Building macOS ARM64 (Apple Silicon)..."
	$(CARGO) build --release --target aarch64-apple-darwin
	cp target/aarch64-apple-darwin/release/ztl $(BUILD_DIR)/ztl-macos-arm64
	@echo "✅ macOS ARM64 build complete: $(BUILD_DIR)/ztl-macos-arm64"

macos-universal: macos-x64 macos-arm64
	@echo "🔨 Creating macOS Universal Binary..."
	lipo -create \
		$(BUILD_DIR)/ztl-macos-x64 \
		$(BUILD_DIR)/ztl-macos-arm64 \
		-output $(BUILD_DIR)/ztl-macos-universal
	@echo "✅ macOS Universal build complete: $(BUILD_DIR)/ztl-macos-universal"

#═══════════════════════════════════════════════════════════════════════════════
# ALL PLATFORMS
#═══════════════════════════════════════════════════════════════════════════════

all-platforms: windows linux macos
	@echo ""
	@echo "╔══════════════════════════════════════════════════════════════════╗"
	@echo "║              ✅ ALL BUILDS COMPLETE!                              ║"
	@echo "╠══════════════════════════════════════════════════════════════════╣"
	@echo "║  Output directory: $(BUILD_DIR)"
	@echo "╚══════════════════════════════════════════════════════════════════╝"
	@ls -la $(BUILD_DIR)/

#═══════════════════════════════════════════════════════════════════════════════
# CLEANUP
#═══════════════════════════════════════════════════════════════════════════════

clean:
	@echo "🧹 Cleaning build artifacts..."
	$(CARGO) clean
	rm -rf $(BUILD_DIR)
	@echo "✅ Clean complete!"
