#!/bin/bash

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}Please run as root${NC}"
    exit 1
fi

echo "Installing ZTL for Linux..."

# Create ztl user if it doesn't exist
if ! id "ztl" &>/dev/null; then
    useradd -r -s /bin/false ztl
fi

# Create required directories
mkdir -p /var/lib/ztl
chown ztl:ztl /var/lib/ztl
chmod 755 /var/lib/ztl

# Install binary
cp target/release/ztl /usr/local/bin/
chmod +x /usr/local/bin/ztl

# Install service file
cp installer-script/ztl.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable ztl
systemctl start ztl

echo -e "${GREEN}Installation complete!${NC}"
echo -e "${YELLOW}Service status:${NC}"
systemctl status ztl 