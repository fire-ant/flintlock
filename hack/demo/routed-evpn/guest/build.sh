#!/bin/sh
# Builds bin/etcd-initramfs.gz for the etcd microVMs from a static busybox,
# standin, etcd, etcdctl and guest/init. Runs in busybox:1.37-musl with the
# demo directory at /demo.
set -eu

bin=/demo/chained-cilium/bin
root=/tmp/initramfs
mkdir -p "$root/bin" "$root/dev" "$root/proc" "$root/sys" "$root/tmp"

cp /bin/busybox "$root/bin/busybox"
for applet in $(/bin/busybox --list); do
	[ "$applet" = busybox ] || ln -sf busybox "$root/bin/$applet"
done

cp "$bin/standin" "$bin/etcd" "$bin/etcdctl" "$root/bin/"
cp /demo/routed-evpn/guest/init "$root/init"
chmod 755 "$root/init"
mknod -m 600 "$root/dev/console" c 5 1

cd "$root"
find . | cpio -o -H newc 2>/dev/null | gzip -9 >"$bin/etcd-initramfs.gz"
