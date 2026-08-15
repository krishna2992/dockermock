# !/bin/sh

IMAGE_GID=${1}
JAIL_DATASET=${2}
JAIL_ROOT=${3}
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

IMAGES_DATASET="$JAIL_DATASET/images"
IMAGES_PATH="$JAIL_ROOT/images"
IMAGE_DATASET="$IMAGES_DATASET/$IMAGE_GID"
IMAGE_ROOT="$IMAGES_PATH/$IMAGE_GID"
echo "IMAGE_DATASET: $IMAGE_DATASET"
zfs create -p "$IMAGE_DATASET"
zfs set -u mountpoint="$IMAGE_ROOT" "$IMAGE_DATASET"

$SCRIPT_DIR/makeimage.sh "$IMAGE_ROOT" 

# Create snaphost
zfs snapshot "$IMAGE_DATASET@base"

echo "Image extracted at $IMAGE_ROOT"