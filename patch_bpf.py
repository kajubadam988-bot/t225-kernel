#!/usr/bin/env python3
"""patch_bpf.py [kernel_source_dir]

Upstream 5.2 BPF backports for the T225 4.19 kernel. Idempotent.
 step 1: BPF_MAP_FREEZE. Userspace can no longer update/delete a frozen map.
 step 2: BPF_F_RDONLY_PROG / BPF_F_WRONLY_PROG map flags (array and hash maps),
         enforced by the verifier.
 step 3: BTF_KIND_FLOAT (upstream 5.13).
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


def has(path, token):
    return token in open(os.path.join(root, path)).read()


uapi = "include/uapi/linux/bpf.h"
sc = "kernel/bpf/syscall.c"
vf = "kernel/bpf/verifier.c"

# ---- step 1: BPF_MAP_FREEZE ----
if not has(sc, "BPF_MAP_FREEZE"):
    sub(uapi, "\tBPF_TASK_FD_QUERY,\n};",
        "\tBPF_TASK_FD_QUERY,\n\tBPF_MAP_FREEZE = 22,\n};")

    # hidden from genksyms so vendor module CRCs do not change; fits in the existing hole
    sub("include/linux/bpf.h", "\tbool unpriv_array;\n",
        "\tbool unpriv_array;\n#ifndef __GENKSYMS__\n\tbool frozen;\n#endif\n")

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

# ---- step 2: BPF_F_RDONLY_PROG / BPF_F_WRONLY_PROG ----
if not has(uapi, "BPF_F_RDONLY_PROG"):
    sub(uapi, "#define BPF_F_STACK_BUILD_ID\t(1U << 5)\n",
        "#define BPF_F_STACK_BUILD_ID\t(1U << 5)\n\n"
        "/* Flags for BPF program side access to a map */\n"
        "#define BPF_F_RDONLY_PROG\t(1U << 7)\n"
        "#define BPF_F_WRONLY_PROG\t(1U << 8)\n")

    both = "(BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG)"

    am = "kernel/bpf/arraymap.c"
    sub(am, "(BPF_F_NUMA_NODE | BPF_F_RDONLY | BPF_F_WRONLY)\n",
        "(BPF_F_NUMA_NODE | BPF_F_RDONLY | BPF_F_WRONLY | \\\n\t BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG)\n")
    sub(am, "\t    (percpu && numa_node != NUMA_NO_NODE))\n",
        "\t    (percpu && numa_node != NUMA_NO_NODE) ||\n"
        "\t    (attr->map_flags & " + both + ") ==\n"
        "\t    " + both + ")\n")
    # fd arrays (prog, perf event, cgroup, array of maps) do not support the flags
    sub(am, "\tif (attr->value_size != sizeof(u32))\n\t\treturn -EINVAL;\n\treturn array_map_alloc_check(attr);",
        "\tif (attr->value_size != sizeof(u32) ||\n"
        "\t    attr->map_flags & " + both + ")\n"
        "\t\treturn -EINVAL;\n\treturn array_map_alloc_check(attr);")

    ht = "kernel/bpf/hashtab.c"
    sub(ht, "\t BPF_F_RDONLY | BPF_F_WRONLY)\n",
        "\t BPF_F_RDONLY | BPF_F_WRONLY |\t\t\t\t\t\\\n\t BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG)\n")
    sub(ht, "\tif (!lru && percpu_lru)\n",
        "\tif ((attr->map_flags & " + both + ") ==\n"
        "\t    " + both + ")\n"
        "\t\treturn -EINVAL;\n\n"
        "\tif (attr->map_type == BPF_MAP_TYPE_HASH_OF_MAPS &&\n"
        "\t    attr->map_flags & " + both + ")\n"
        "\t\treturn -EINVAL;\n\n"
        "\tif (!lru && percpu_lru)\n")

    helper = """/* program side access permitted by the map flags */
static int check_map_access_type(struct bpf_verifier_env *env, u32 regno,
				 enum bpf_access_type type)
{
	struct bpf_map *map = cur_regs(env)[regno].map_ptr;

	if ((type == BPF_WRITE && (map->map_flags & BPF_F_RDONLY_PROG)) ||
	    (type == BPF_READ && (map->map_flags & BPF_F_WRONLY_PROG))) {
		verbose(env, "R%d %s into map forbidden\\n", regno,
			type == BPF_WRITE ? "write" : "read");
		return -EACCES;
	}
	return 0;
}

"""
    anchor = "/* check read/write into a map element with possible variable offset */\n"
    sub(vf, anchor, helper + anchor)

    # direct load/store
    sub(vf, "\t\terr = check_map_access(env, regno, off, size, false);\n",
        "\t\tif (check_map_access_type(env, regno, t))\n"
        "\t\t\treturn -EACCES;\n"
        "\t\terr = check_map_access(env, regno, off, size, false);\n")

    # map value passed to a helper as a memory buffer
    sub(vf, "\tcase PTR_TO_MAP_VALUE:\n\t\treturn check_map_access(env, regno, reg->off, access_size,\n",
        "\tcase PTR_TO_MAP_VALUE:\n"
        "\t\tif (check_map_access_type(env, regno,\n"
        "\t\t\t\t\t  meta && meta->raw_mode ? BPF_WRITE :\n"
        "\t\t\t\t\t\t\t\t     BPF_READ))\n"
        "\t\t\treturn -EACCES;\n"
        "\t\treturn check_map_access(env, regno, reg->off, access_size,\n")

    # bpf_map_update_elem / bpf_map_delete_elem called from a program
    sub(vf, "\tif (!BPF_MAP_PTR(aux->map_state))\n",
        "\tif ((meta->map_ptr->map_flags & BPF_F_RDONLY_PROG) &&\n"
        "\t    (func_id == BPF_FUNC_map_update_elem ||\n"
        "\t     func_id == BPF_FUNC_map_delete_elem)) {\n"
        "\t\tverbose(env, \"write into map forbidden\\n\");\n"
        "\t\treturn -EACCES;\n"
        "\t}\n\n"
        "\tif (!BPF_MAP_PTR(aux->map_state))\n")

# ---- step 3: BTF_KIND_FLOAT ----
btfh = "include/uapi/linux/btf.h"
if not has(btfh, "BTF_KIND_FLOAT"):
    bc = "kernel/bpf/btf.c"
    # kind 16 needs a 5 bit kind field
    sub(btfh, "(((info) >> 24) & 0x0f)", "(((info) >> 24) & 0x1f)")
    sub(btfh, "#define BTF_KIND_MAX\t\t11\n#define NR_BTF_KINDS\t\t12\n",
        "#define BTF_KIND_FLOAT\t\t16\t/* Floating point, 12-15 not supported */\n"
        "#define BTF_KIND_MAX\t\t16\n#define NR_BTF_KINDS\t\t17\n")
    sub(bc, "#define BTF_INFO_MASK 0x0f00ffff\n", "#define BTF_INFO_MASK 0x1f00ffff\n")
    sub(bc, '\t[BTF_KIND_RESTRICT]\t= "RESTRICT",\n',
        '\t[BTF_KIND_RESTRICT]\t= "RESTRICT",\n\t[BTF_KIND_FLOAT]\t= "FLOAT",\n')
    sub(bc, "\tcase BTF_KIND_ENUM:\n\t\treturn true;\n",
        "\tcase BTF_KIND_ENUM:\n\tcase BTF_KIND_FLOAT:\n\t\treturn true;\n")

    ops = """static s32 btf_float_check_meta(struct btf_verifier_env *env,
				const struct btf_type *t,
				u32 meta_left)
{
	if (btf_type_vlen(t)) {
		btf_verifier_log_type(env, t, "vlen != 0");
		return -EINVAL;
	}

	if (t->size != 2 && t->size != 4 && t->size != 8 && t->size != 12 &&
	    t->size != 16) {
		btf_verifier_log_type(env, t, "Invalid type_size");
		return -EINVAL;
	}

	btf_verifier_log_type(env, t, NULL);

	return 0;
}

static int btf_float_check_member(struct btf_verifier_env *env,
				  const struct btf_type *struct_type,
				  const struct btf_member *member,
				  const struct btf_type *member_type)
{
	u32 align = min_t(u32, sizeof(void *), member_type->size);
	u32 start_bytes = BITS_ROUNDDOWN_BYTES(member->offset);

	if (BITS_PER_BYTE_MASKED(member->offset) || start_bytes % align) {
		btf_verifier_log_member(env, struct_type, member,
					"Member is not properly aligned");
		return -EINVAL;
	}

	if (start_bytes + member_type->size > struct_type->size) {
		btf_verifier_log_member(env, struct_type, member,
					"Member exceeds struct_size");
		return -EINVAL;
	}

	return 0;
}

static void btf_float_log(struct btf_verifier_env *env,
			  const struct btf_type *t)
{
	btf_verifier_log(env, "size=%u", t->size);
}

static struct btf_kind_operations float_ops = {
	.check_meta = btf_float_check_meta,
	.resolve = btf_df_resolve,
	.check_member = btf_float_check_member,
	.log_details = btf_float_log,
	.seq_show = btf_df_seq_show,
};

"""
    anchor = "static const struct btf_kind_operations * const kind_ops[NR_BTF_KINDS] = {\n"
    sub(bc, anchor, ops + anchor)
    sub(bc, "\t[BTF_KIND_RESTRICT] = &modifier_ops,\n",
        "\t[BTF_KIND_RESTRICT] = &modifier_ops,\n\t[BTF_KIND_FLOAT] = &float_ops,\n")
    # kinds 12-15 have no handler and must be rejected
    sub(bc, "\t    BTF_INFO_KIND(t->info) == BTF_KIND_UNKN) {\n",
        "\t    BTF_INFO_KIND(t->info) == BTF_KIND_UNKN ||\n"
        "\t    !kind_ops[BTF_INFO_KIND(t->info)]) {\n")

for path, text in files.items():
    open(os.path.join(root, path), "w").write(text)
    print("patched", path)
