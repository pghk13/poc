# Linux Kernel Filesystem Bug Reproducers

Standalone C reproducers and shared kernel configuration verified on `linux-next`.

## Test Environment

- **Tree:** `linux-next` (`next-20261217`, commit `4ec6bc80cce1534fe02ad10f031a47952b7affa7`)
- **Architecture:** `x86_64` (QEMU with KASAN)
- **Compiler:** `gcc 11.5.0`
- **Kernel Config:** [`configs/linux-next-20261217.config`](configs/linux-next-20261217.config)

## Cases

| Directory | Subsystem | KASAN Report | Location |
| :--- | :--- | :--- | :--- |
| [`xfs-xlog_recover_add_to_trans`](xfs-xlog_recover_add_to_trans/repro.c) | `fs/xfs` | `slab-out-of-bounds` in `xlog_recover_add_to_trans` | `fs/xfs/xfs_log_recover.c:2223` |
| [`xfs-xfs_btree_lookup_get_block`](xfs-xfs_btree_lookup_get_block/repro.c) | `fs/xfs` | `slab-out-of-bounds` in `xfs_btree_lookup_get_block` | `fs/xfs/libxfs/xfs_btree.c:1898` |
| [`f2fs-f2fs_get_node_info`](f2fs-f2fs_get_node_info/repro.c) | `fs/f2fs` | `slab-out-of-bounds` in `f2fs_get_node_info` | `fs/f2fs/node.c:640` |
| [`nilfs2-nilfs_permission`](nilfs2-nilfs_permission/repro.c) | `fs/nilfs2` | `slab-use-after-free` in `nilfs_permission` | `fs/nilfs2/inode.c:926` |
| [`nilfs2-nilfs_segctor_sync`](nilfs2-nilfs_segctor_sync/repro.c) | `fs/nilfs2` | `slab-use-after-free` in `_raw_spin_lock` (`nilfs_segctor_sync`) | `fs/nilfs2/segment.c:2254` |
| [`ocfs2-jbd2_journal_update_sb_errno`](ocfs2-jbd2_journal_update_sb_errno/repro.c) | `fs/ocfs2` / `jbd2` | `null-ptr-deref` in `jbd2_journal_update_sb_errno` | `fs/jbd2/journal.c:2056` |
| [`ocfs2-ocfs2_dx_dir_lookup_rec`](ocfs2-ocfs2_dx_dir_lookup_rec/repro.c) | `fs/ocfs2` | `use-after-free` in `ocfs2_dx_dir_lookup_rec` | `fs/ocfs2/dir.c:953` |
| [`jfs-ea_get_hexdump`](jfs-ea_get_hexdump/repro.c) | `fs/jfs` | `slab-out-of-bounds` in `hex_dump_to_buffer` (`ea_get`) | `fs/jfs/xattr.c:569` |
| [`orangefs-debug_string_to_mask`](orangefs-debug_string_to_mask/repro.c) | `fs/orangefs` | `slab-out-of-bounds` in `debug_string_to_mask` | `fs/orangefs/orangefs-debugfs.c:918` |
| [`ext4-ext4_search_dir`](ext4-ext4_search_dir/repro.c) | `fs/ext4` | `use-after-free` in `ext4_search_dir` | `fs/ext4/namei.c:1316` |
| [`ext4-ext4_insert_dentry`](ext4-ext4_insert_dentry/repro.c) | `fs/ext4` | `slab-use-after-free` in `ext4_insert_dentry` | `fs/ext4/namei.c` |
| [`jfs-dbFree-uaf`](jfs-dbFree-uaf/repro.c) | `fs/jfs` | `slab-use-after-free` in `mutex_lock` / `dbFree` | `fs/jfs/jfs_dmap.c` |

## Usage

Each reproducer is a standalone C file and requires root privileges inside a test VM (for loop mount / debugfs / sysctl):

```sh
gcc -O2 -pthread <dir>/repro.c -o repro
./repro
```
