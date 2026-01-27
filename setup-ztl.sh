#!/usr/bin/env bash
set -euo pipefail

# ZTL Cross-Platform Setup Script
# Detects OS, sets permissions, handles quarantine, and installs autostart
# Supports: Linux and macOS

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging functions
info() { echo -e "${BLUE}[INFO]${NC} $*"; }
success() { echo -e "${GREEN}[SUCCESS]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

# Script configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZTL_BINARY="${ZTL_BINARY:-$SCRIPT_DIR/ztl}"
OS_TYPE="$(uname -s)"

# ------------------------------
# OS Detection and Validation
# ------------------------------
detect_os() {
    case "$OS_TYPE" in
        "Linux")
            info "Detected Linux system"
            OS="linux"
            ;;
        "Darwin")
            info "Detected macOS system"
            OS="macos"
            ;;
        *)
            error "Unsupported operating system: $OS_TYPE"
            error "This script supports Linux and macOS only"
            exit 1
            ;;
    esac
}

# ------------------------------
# Binary Validation
# ------------------------------
validate_binary() {
    if [[ ! -f "$ZTL_BINARY" ]]; then
        error "ZTL binary not found at: $ZTL_BINARY"
        error "Please ensure the 'ztl' binary is in the same directory as this script"
        error "Or set ZTL_BINARY environment variable to the correct path"
        exit 1
    fi
    
    info "Found ZTL binary at: $ZTL_BINARY"
}

# ------------------------------
# Set Execute Permissions
# ------------------------------
set_permissions() {
    info "Setting execute permissions for ZTL binary..."
    
    if chmod +x "$ZTL_BINARY"; then
        success "Execute permissions set successfully"
    else
        error "Failed to set execute permissions"
        exit 1
    fi
    
    # Verify permissions
    if [[ -x "$ZTL_BINARY" ]]; then
        success "ZTL binary is now executable"
    else
        error "ZTL binary is still not executable"
        exit 1
    fi
}

# ------------------------------
# macOS Quarantine Removal
# ------------------------------
remove_quarantine_macos() {
    if [[ "$OS" != "macos" ]]; then
        return 0
    fi
    
    info "Removing macOS quarantine attribute..."
    
    # Check if quarantine attribute exists
    if xattr -l "$ZTL_BINARY" 2>/dev/null | grep -q "com.apple.quarantine"; then
        info "Quarantine attribute detected, removing..."
        
        if xattr -d com.apple.quarantine "$ZTL_BINARY" 2>/dev/null; then
            success "Quarantine attribute removed successfully"
        else
            warn "Failed to remove quarantine attribute (this may be normal)"
            warn "You might need to manually allow the binary in System Preferences > Security & Privacy"
        fi
    else
        info "No quarantine attribute found (binary is clean)"
    fi
    
    # Additional macOS security bypass attempts
    info "Attempting to clear all extended attributes..."
    if xattr -c "$ZTL_BINARY" 2>/dev/null; then
        success "All extended attributes cleared"
    else
        warn "Could not clear all extended attributes"
    fi
}

# ------------------------------
# Test Binary Execution
# ------------------------------
test_binary() {
    info "Testing ZTL binary execution..."
    
    # Test with --help flag (should exit quickly)
    if timeout 10s "$ZTL_BINARY" --help >/dev/null 2>&1; then
        success "ZTL binary executes successfully"
    else
        warn "ZTL binary test failed or timed out"
        warn "This might be due to missing dependencies or security restrictions"
        
        if [[ "$OS" == "macos" ]]; then
            warn "On macOS, you may need to:"
            warn "1. Go to System Preferences > Security & Privacy"
            warn "2. Click 'Allow Anyway' for the ZTL binary"
            warn "3. Re-run this script"
        fi
    fi
}

# ------------------------------
# Install Autostart
# ------------------------------
install_autostart() {
    info "Installing ZTL autostart configuration..."
    
    # Run ZTL with --install-autostart flag
    if "$ZTL_BINARY" --install-autostart; then
        success "Autostart installation completed successfully"
        
        case "$OS" in
            "linux")
                success "ZTL will now start automatically on login (XDG autostart)"
                info "Systemd user service may also be configured if available"
                ;;
            "macos")
                success "ZTL LaunchAgent installed and started"
                info "ZTL will now start automatically on login"
                ;;
        esac
    else
        error "Autostart installation failed"
        error "Please check the error messages above"
        exit 1
    fi
}

# ------------------------------
# Display System Information
# ------------------------------
show_system_info() {
    info "System Information:"
    echo "  OS: $OS_TYPE ($OS)"
    echo "  ZTL Binary: $ZTL_BINARY"
    echo "  Binary Size: $(du -h "$ZTL_BINARY" | cut -f1)"
    echo "  Permissions: $(ls -la "$ZTL_BINARY" | cut -d' ' -f1)"
    
    if [[ "$OS" == "macos" ]]; then
        echo "  Extended Attributes: $(xattr -l "$ZTL_BINARY" 2>/dev/null | wc -l | tr -d ' ') attributes"
    fi
}

# ------------------------------
# Main Setup Function
# ------------------------------
main() {
    echo "============================================"
    echo "         ZTL Cross-Platform Setup"
    echo "============================================"
    echo
    
    # Step 1: Detect OS
    detect_os
    echo
    
    # Step 2: Validate binary
    validate_binary
    echo
    
    # Step 3: Show system info
    show_system_info
    echo
    
    # Step 4: Set permissions
    set_permissions
    echo
    
    # Step 5: Remove quarantine (macOS only)
    if [[ "$OS" == "macos" ]]; then
        remove_quarantine_macos
        echo
    fi
    
    # Step 6: Test binary
    test_binary
    echo
    
    # Step 7: Install autostart
    install_autostart
    echo
    
    # Final success message
    echo "============================================"
    success "ZTL Setup Complete!"
    echo "============================================"
    echo
    
    case "$OS" in
        "linux")
            info "Next steps:"
            echo "  • ZTL will start automatically on your next login"
            echo "  • You can also start it manually: $ZTL_BINARY"
            echo "  • Check logs with: journalctl --user -u ztl.service -f"
            ;;
        "macos")
            info "Next steps:"
            echo "  • ZTL LaunchAgent is now running in the background"
            echo "  • It will start automatically on login"
            echo "  • Check logs: tail -f ~/Library/Logs/ztl.log"
            echo "  • Control with: launchctl list | grep ztl"
            ;;
    esac
    
    echo
    info "ZTL should now be accessible via ngrok tunnel"
    info "Check your Telegram bot for the tunnel URL"
}

# ------------------------------
# Error Handling
# ------------------------------
cleanup() {
    if [[ $? -ne 0 ]]; then
        echo
        error "Setup failed! Please check the error messages above."
        
        if [[ "$OS" == "macos" ]]; then
            echo
            warn "macOS Troubleshooting:"
            echo "  • Try running: sudo spctl --master-disable"
            echo "  • Go to System Preferences > Security & Privacy"
            echo "  • Allow the ZTL binary to run"
            echo "  • Re-run this setup script"
        fi
        
        echo
        info "For support, please check the DEPENDENCIES.md file"
    fi
}

trap cleanup EXIT

# ------------------------------
# Script Entry Point
# ------------------------------
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
