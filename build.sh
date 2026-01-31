#!/bin/bash
# ZTL Cross-Platform Build Script
# Supports: Windows, Linux, macOS for multiple architectures

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Output directory
BUILD_DIR="target/release-builds"

print_header() {
    echo -e "${BLUE}"
    echo "╔══════════════════════════════════════════════════════════════════╗"
    echo "║              ZTL Cross-Platform Build Script                      ║"
    echo "╚══════════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

print_success() {
    echo -e "${GREEN}✅ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠️  $1${NC}"
}

print_error() {
    echo -e "${RED}❌ $1${NC}"
}

print_info() {
    echo -e "${BLUE}🔨 $1${NC}"
}

# Create output directory
mkdir -p "$BUILD_DIR"

# Function to check if a target is installed
check_target() {
    if rustup target list | grep -q "^$1 (installed)"; then
        return 0
    else
        return 1
    fi
}

# Install a target if not present
ensure_target() {
    if ! check_target "$1"; then
        print_info "Installing target: $1"
        rustup target add "$1"
    fi
}

# Build for a specific target
build_target() {
    local TARGET=$1
    local OUTPUT_NAME=$2
    local EXTENSION=${3:-""}  # .exe for Windows
    
    print_info "Building for $TARGET..."
    
    ensure_target "$TARGET"
    
    if cargo build --release --target "$TARGET"; then
        local SRC="target/$TARGET/release/ztl$EXTENSION"
        local DST="$BUILD_DIR/$OUTPUT_NAME$EXTENSION"
        
        if [ -f "$SRC" ]; then
            cp "$SRC" "$DST"
            local SIZE=$(ls -lh "$DST" | awk '{print $5}')
            print_success "$OUTPUT_NAME ($SIZE)"
        else
            print_error "Binary not found: $SRC"
        fi
    else
        print_error "Build failed for $TARGET"
    fi
}

# Windows builds
build_windows() {
    echo ""
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}                        WINDOWS BUILDS                              ${NC}"
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    
    build_target "x86_64-pc-windows-msvc" "ztl-windows-x64" ".exe"
    build_target "i686-pc-windows-msvc" "ztl-windows-x86" ".exe"
    build_target "aarch64-pc-windows-msvc" "ztl-windows-arm64" ".exe"
}

# Windows GNU builds (for cross-compilation from Linux/macOS)
build_windows_gnu() {
    echo ""
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}                    WINDOWS BUILDS (MinGW)                          ${NC}"
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    
    build_target "x86_64-pc-windows-gnu" "ztl-windows-x64-gnu" ".exe"
    build_target "i686-pc-windows-gnu" "ztl-windows-x86-gnu" ".exe"
}

# Linux builds
build_linux() {
    echo ""
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}                         LINUX BUILDS                               ${NC}"
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    
    build_target "x86_64-unknown-linux-gnu" "ztl-linux-x64" ""
    build_target "i686-unknown-linux-gnu" "ztl-linux-x86" ""
    build_target "aarch64-unknown-linux-gnu" "ztl-linux-arm64" ""
    build_target "armv7-unknown-linux-gnueabihf" "ztl-linux-armv7" ""
}

# Linux static builds (musl)
build_linux_static() {
    echo ""
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}                    LINUX STATIC BUILDS (musl)                      ${NC}"
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    
    build_target "x86_64-unknown-linux-musl" "ztl-linux-x64-static" ""
    build_target "aarch64-unknown-linux-musl" "ztl-linux-arm64-static" ""
}

# macOS builds
build_macos() {
    echo ""
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}                         MACOS BUILDS                               ${NC}"
    echo -e "${YELLOW}═══════════════════════════════════════════════════════════════════${NC}"
    
    build_target "x86_64-apple-darwin" "ztl-macos-x64" ""
    build_target "aarch64-apple-darwin" "ztl-macos-arm64" ""
    
    # Create universal binary
    print_info "Creating macOS Universal Binary..."
    if [ -f "$BUILD_DIR/ztl-macos-x64" ] && [ -f "$BUILD_DIR/ztl-macos-arm64" ]; then
        lipo -create \
            "$BUILD_DIR/ztl-macos-x64" \
            "$BUILD_DIR/ztl-macos-arm64" \
            -output "$BUILD_DIR/ztl-macos-universal"
        print_success "ztl-macos-universal"
    else
        print_warning "Cannot create universal binary - missing architectures"
    fi
}

# Install all targets
install_targets() {
    print_info "Installing all cross-compilation targets..."
    
    local TARGETS=(
        "x86_64-pc-windows-msvc"
        "x86_64-pc-windows-gnu"
        "i686-pc-windows-msvc"
        "i686-pc-windows-gnu"
        "aarch64-pc-windows-msvc"
        "x86_64-unknown-linux-gnu"
        "x86_64-unknown-linux-musl"
        "i686-unknown-linux-gnu"
        "aarch64-unknown-linux-gnu"
        "aarch64-unknown-linux-musl"
        "armv7-unknown-linux-gnueabihf"
        "x86_64-apple-darwin"
        "aarch64-apple-darwin"
    )
    
    for target in "${TARGETS[@]}"; do
        ensure_target "$target"
    done
    
    print_success "All targets installed!"
}

# Show usage
usage() {
    echo "Usage: $0 [command]"
    echo ""
    echo "Commands:"
    echo "  windows       Build for all Windows targets (requires MSVC)"
    echo "  windows-gnu   Build for Windows using MinGW (cross-compile)"
    echo "  linux         Build for all Linux targets"
    echo "  linux-static  Build static Linux binaries (musl)"
    echo "  macos         Build for all macOS targets"
    echo "  all           Build for ALL platforms"
    echo "  install       Install all Rust cross-compilation targets"
    echo "  clean         Clean build artifacts"
    echo "  list          List all built binaries"
    echo ""
}

# List built binaries
list_binaries() {
    echo ""
    echo -e "${BLUE}Built binaries in $BUILD_DIR:${NC}"
    echo ""
    if [ -d "$BUILD_DIR" ]; then
        ls -lh "$BUILD_DIR/" 2>/dev/null || echo "No binaries found"
    else
        echo "Build directory does not exist"
    fi
}

# Main
print_header

case "${1:-}" in
    windows)
        build_windows
        ;;
    windows-gnu)
        build_windows_gnu
        ;;
    linux)
        build_linux
        ;;
    linux-static)
        build_linux_static
        ;;
    macos)
        build_macos
        ;;
    all)
        build_windows 2>/dev/null || build_windows_gnu
        build_linux
        build_macos
        ;;
    install)
        install_targets
        ;;
    clean)
        print_info "Cleaning build artifacts..."
        cargo clean
        rm -rf "$BUILD_DIR"
        print_success "Clean complete!"
        ;;
    list)
        list_binaries
        ;;
    *)
        usage
        ;;
esac

echo ""
list_binaries
