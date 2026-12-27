#!/usr/bin/env python3
"""patch_bpf.py [kernel_source_dir]

Backports the BPF_MAP_FREEZE command (upstream 5.2) to the T225 4.19 kernel.
After freeze, userspace can no longer update or delete entries of that map.
BPF programs can still write to it, same as upstream. Idempotent.
"""
import os
import sys

root = sys.argv[1] if len(sys.argv) > 1 else "."
files = {}


def sub(path, old, new, count=1):
    if path not in files:
        files[path] = open(os.path.join(root, path)).read()
    found = files[path].count(old)
    if found != count:
        sys.exit("ERROR: %s: expected %d match(es), found %d for %r" % (path, count, found, old))
    files[path] = files[path].replace(old, new)


if "BPF_MAP_FREEZE" in open(os.path.join(root, "kernel/bpf/syscall.c")).read():
    print("BPF_MAP_FREEZE already present")
    sys.exit(0)

uapi = "include/uapi/linux/bpf.h"
sub(uapi, "\tBPF_TASK_FD_QUERY,\n};",
    "\tBPF_TASK_FD_QUERY,\n\tBPF_MAP_FREEZE = 22,\n};")

# hidden from genksyms so vendor module CRCs do not change; fits in the existing hole
sub("include/linux/bpf.h", "\tbool unpriv_array;\n",
    "\tbool unpriv_array;\n#ifndef __GENKSYMS__\n\tbool frozen;\n#endif\n")

sc = "kernel/bpf/syscall.c"
sub(sc, "\tif (!(f.file->f_mode & FMODE_CAN_WRITE)) {\n",
    "\tif (!(f.file->f_mode & FMODE_CAN_WRITE) || READ_ONCE(map->frozen)) {\n", count=2)

freeze = """#define BPF_MAP_FREEZE_LAST_FIELD map_fd

static int map_freeze(const union bpf_attr *attr)
{
	int err = 0, ufd = attr->map_fd;
	struct bpf_map *map;
	struct fd f;

	if (CHECK_ATTR(BPF_MAP_FREEZE))
		return -EINVAL;

	f = fdget(ufd);
	map = __bpf_map_get(f);
	if (IS_ERR(map))
		return PTR_ERR(map);

	if (!(f.file->f_mode & FMODE_CAN_WRITE) || !capable(CAP_SYS_ADMIN))
		err = -EPERM;
	else if (cmpxchg(&map->frozen, false, true))
		err = -EBUSY;

	fdput(f);
	return err;
}

"""
anchor = "static int find_prog_type(enum bpf_prog_type type, struct bpf_prog *prog)"
sub(sc, anchor, freeze + anchor)
sub(sc, "\tcase BPF_MAP_GET_NEXT_KEY:\n",
    "\tcase BPF_MAP_FREEZE:\n\t\terr = map_freeze(&attr);\n\t\tbreak;\n\tcase BPF_MAP_GET_NEXT_KEY:\n")

for path, text in files.items():
    open(os.path.join(root, path), "w").write(text)
    print("patched", path)
