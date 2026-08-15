#!/bin/sh
set -eu
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
# Find the ZFS dataset mounted at /
ROOT_DATASET="$(zfs list -H -o name,mountpoint /  | awk '$2 == "/" {split($1,a,"/"); print a[1]}'  2>/dev/null | head -n 1)"

if [ -z "$ROOT_DATASET" ]; then
    echo "Error: could not determine ZFS root dataset mounted at /" >&2
    exit 1
fi

echo "ZFS root dataset: $ROOT_DATASET"

JAIL_DATASET="${ROOT_DATASET}/jail"
IMAGES_DATASET="${JAIL_DATASET}/images"
CONTAINERS_DATASET="${JAIL_DATASET}/containers"

# Create datasets if they don't already exist
zfs create -p "$JAIL_DATASET"
zfs set -u mountpoint="$JAIL_ROOT" "$JAIL_DATASET"
zfs create -p "$IMAGES_DATASET"
zfs set -u mountpoint="$JAIL_ROOT/images" "$IMAGES_DATASET"
zfs create -p "$CONTAINERS_DATASET"
zfs set -u mountpoint="$JAIL_ROOT/containers" "$CONTAINERS_DATASET"

echo "Created:"
echo "  $JAIL_DATASET    --> $JAIL_ROOT" 
echo "  $IMAGES_DATASET  --> $JAIL_ROOT/images"
echo "  $CONTAINERS_DATASET --> $JAIL_ROOT/containers"

mkdir -p settings

cat > settings/env.py <<EOF
CONTAINER_ROOT   = "$CONTAINERS_DATASET"
IMAGE_ROOT       = "$IMAGES_DATASET"

VOLUME_MOUNT_ROOT    = "$JAIL_ROOT/volumes"
CONTAINER_MOUNT_ROOT = "$JAIL_ROOT/containers"
IMAGE_MOUNT_ROOT     = "$JAIL_ROOT/images"

EOF

IMAGE_GID=$(uuidgen | cut -c1-16)
# Create first image
$SCRIPT_DIR/image.sh "${IMAGE_GID}" "$JAIL_DATASET" "$JAIL_ROOT" 

./env/bin/python $SCRIPT_DIR/migrate.py "${IMAGE_GID}"
