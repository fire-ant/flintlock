#!/bin/sh
# Builds bin/initramfs.gz for the demo microVM from a static busybox,
# bin/chaindrive and guest/init. Runs in busybox:1.37-musl, whose busybox is
# static, with the demo directory mounted at /demo.
set -eu

root=/tmp/initramfs
mkdir -p "$root/bin" "$root/dev" "$root/proc" "$root/sys" "$root/tmp"

cp /bin/busybox "$root/bin/busybox"
for applet in $(/bin/busybox --list); do
	[ "$applet" = busybox ] || ln -sf busybox "$root/bin/$applet"
done

cp /demo/bin/chaindrive "$root/bin/chaindrive"
cp /demo/guest/init "$root/init"
chmod 755 "$root/init"
mknod -m 600 "$root/dev/console" c 5 1

cd "$root"
find . | cpio -o -H newc 2>/dev/null | gzip -9 >/demo/bin/initramfs.gz
