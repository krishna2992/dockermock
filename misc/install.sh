# !/bin/sh

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}{sys.version_info.minor}")')
export JAIL_ROOT="/jail"
#  First install pkg requirments
ASSUME_ALWAYS=yes sudo pkg install -y "py${PYTHON_VERSION}-sqlite3" libpfctl "py${PYTHON_VERSION}-libzfs"

NEEDS_REBOOT=0
# Set rctl enable in loader
LOADER_CONF="/boot/loader.conf"
if [ "$(sysctl -n kern.racct.enable 2>/dev/null)" != "1" ]; then
    if grep -Eq '^[[:space:]]*kern\.racct\.enable[[:space:]]*=' "$LOADER_CONF"; then
        sed -i '' \
            -E 's|^[[:space:]]*kern\.racct\.enable[[:space:]]*=.*$|kern.racct.enable=1|' \
            "$LOADER_CONF"
    else
        echo "kern.racct.enable=1" >> "$LOADER_CONF"
    fi
    NEEDS_REBOOT=1
else
    echo "RACT Already enabled"
fi

# Create a venv for dependencies installation
python3 -m venv --system-site-packages env
. env/bin/activate

./env/bin/python -m ensurepip
./env/bin/python -m pip install -r "$SCRIPT_DIR/requirments.txt"

# Setup Storage Configuration
"$SCRIPT_DIR/storage.sh"

# Deactivate env 
deactivate

# Create pf nat.conf file
"$SCRIPT_DIR/network.sh"
# Add this to pf.conf
mkdir -p /etc/pf.conf.d/
cp $SCRIPT_DIR/nat.conf /etc/pf.conf.d/nat.conf

line='include "/etc/pf.conf.d/nat.conf"'
file='/etc/pf.conf'

if ! grep -Fqx "$line" "$file"; then
    echo "Adding $line to /etc/pf.conf"
    sed -i '' '1i\
include "/etc/pf.conf.d/nat.conf"
    ' /etc/pf.conf
fi
# restart pf service
service pf restart

if [ "$NEEDS_REBOOT" -eq 1 ]; then
    echo "A reboot is required for the change to take effect."
fi

echo "Installation succesful"
echo "RUN misc/start.sh from repo root to start server"