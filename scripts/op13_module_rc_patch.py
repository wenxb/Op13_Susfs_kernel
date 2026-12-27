#!/usr/bin/env python3
import sys

p = sys.argv[1]
s = open(p, encoding='utf-8').read()

if 'MODULE_RC_PATH_VOLD' in s:
    print('module_rc: already present')
    sys.exit(0)

anchor = 'const size_t ksu_rc_len = sizeof(KERNEL_SU_RC) - 1;\n'
if anchor not in s:
    raise SystemExit('anchor ksu_rc_len not found')

module_code = r'''
// OP13: module initrc injection (backported from SukiSU-Nova builtin-new)
#define MODULE_RC_PATH_VOLD "/metadata/vold/ksu/modules.rc"
#define MODULE_RC_PATH_WATCHDOG "/metadata/watchdog/ksu/modules.rc"
#define MODULE_RC_PATH_DEFAULT "/metadata/ksu/modules.rc"
#define MODULE_RC_MAX (1u << 20)
static char *module_rc_buf;
static size_t module_rc_len = 0;
static ssize_t module_rc_pos;

static struct file *open_module_rc(const char **chosen_path)
{
    struct file *f = filp_open(MODULE_RC_PATH_VOLD, O_RDONLY, 0);
    if (!IS_ERR(f)) {
        *chosen_path = MODULE_RC_PATH_VOLD;
        return f;
    }
    f = filp_open(MODULE_RC_PATH_WATCHDOG, O_RDONLY, 0);
    if (!IS_ERR(f)) {
        *chosen_path = MODULE_RC_PATH_WATCHDOG;
        return f;
    }
    f = filp_open(MODULE_RC_PATH_DEFAULT, O_RDONLY, 0);
    if (!IS_ERR(f)) {
        *chosen_path = MODULE_RC_PATH_DEFAULT;
        return f;
    }
    *chosen_path = MODULE_RC_PATH_DEFAULT;
    return f;
}

static void load_module_rc_once(void)
{
    static bool loaded = false;
    struct file *f;
    const char *path = NULL;
    loff_t pos = 0;
    ssize_t r;
    size_t fsize;
    const struct cred *old_cred;

    if (loaded)
        return;
    loaded = true;
    if (ksu_no_custom_rc) {
        pr_info("custom rc is disabled\n");
        module_rc_len = 0;
        return;
    }
    old_cred = override_creds(ksu_cred);
    f = open_module_rc(&path);
    if (IS_ERR(f)) {
        pr_info("module rc: open %s failed: %ld\n", path, PTR_ERR(f));
        module_rc_len = 0;
        goto out_revert_creds;
    }
    if (!S_ISREG(file_inode(f)->i_mode)) {
        pr_warn("module rc: %s is not a regular file\n", path);
        module_rc_len = 0;
        goto out_close_file;
    }
    fsize = i_size_read(file_inode(f));
    if (fsize == 0) {
        pr_warn("module rc: skip empty module rc\n");
        module_rc_len = 0;
        goto out_close_file;
    }
    if (fsize > MODULE_RC_MAX)
        fsize = MODULE_RC_MAX;
    module_rc_buf = kvmalloc(fsize, GFP_KERNEL);
    if (!module_rc_buf) {
        pr_err("module rc: alloc %zu failed\n", fsize);
        module_rc_len = 0;
        goto out_close_file;
    }
    r = kernel_read(f, module_rc_buf, fsize, &pos);
    if (r <= 0) {
        pr_err("module rc: read failed: %zd\n", r);
        kvfree(module_rc_buf);
        module_rc_buf = NULL;
        module_rc_len = 0;
        goto out_close_file;
    }
    module_rc_len = r;
    pr_info("module rc: loaded %zu bytes from %s\n", module_rc_len, path);

out_close_file:
    filp_close(f, NULL);
out_revert_creds:
    revert_creds(old_cred);
}

static void free_module_rc(void)
{
    kvfree(module_rc_buf);
    module_rc_buf = NULL;
    module_rc_len = 0;
}

static noinline void set_module_rc_len_vfs(void)
{
    static bool loaded = false;
    struct path path;
    struct inode *inode;
    int err;

    if (loaded)
        return;
    loaded = true;
    if (ksu_no_custom_rc)
        return;
    err = kern_path(MODULE_RC_PATH_VOLD, LOOKUP_FOLLOW, &path);
    if (err)
        err = kern_path(MODULE_RC_PATH_WATCHDOG, LOOKUP_FOLLOW, &path);
    if (err)
        err = kern_path(MODULE_RC_PATH_DEFAULT, LOOKUP_FOLLOW, &path);
    if (err)
        return;
    inode = d_inode(path.dentry);
    if (inode && S_ISREG(inode->i_mode))
        module_rc_len = i_size_read(inode);
    path_put(&path);
    if (module_rc_len > MODULE_RC_MAX)
        module_rc_len = MODULE_RC_MAX;
    pr_info("set_module_rc_len_vfs: %zu\n", module_rc_len);
}
'''
s = s.replace(anchor, anchor + module_code, 1)

old_read_proxy = s[s.index('static ssize_t read_proxy('):s.index('static ssize_t read_iter_proxy(')]
new_read_proxy = r'''static ssize_t read_proxy(struct file *file, char __user *buf, size_t count, loff_t *pos)
{
    ssize_t ret = 0;
    size_t append_count;
    if (ksu_rc_pos && ksu_rc_pos < ksu_rc_len)
        goto append_ksu_rc;
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos < (ssize_t)module_rc_len)
        goto append_module_rc;

    ret = orig_read(file, buf, count, pos);
    if (ret != 0) {
        return ret;
    }
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos >= (ssize_t)module_rc_len) {
        return ret;
    }
    pr_info("read_proxy: orig read finished, start append rc\n");

append_ksu_rc:
    if (ksu_rc_pos < ksu_rc_len) {
        append_count = ksu_rc_len - ksu_rc_pos;
        if (append_count > count - ret)
            append_count = count - ret;
        // copy_to_user returns the number of bytes that could not be copied
        if (copy_to_user(buf + ret, KERNEL_SU_RC + ksu_rc_pos, append_count)) {
            pr_info("read_proxy: append error, totally appended %ld\n", ksu_rc_pos);
            return ret;
        }
        pr_info("read_proxy: append static %zu\n", append_count);
        ksu_rc_pos += append_count;
        ret += append_count;
        if (ksu_rc_pos == ksu_rc_len)
            pr_info("read_proxy: static append done\n");
    }

append_module_rc:
    if (module_rc_buf && module_rc_pos < (ssize_t)module_rc_len && (size_t)ret < count) {
        append_count = module_rc_len - module_rc_pos;
        if (append_count > count - ret)
            append_count = count - ret;
        if (copy_to_user(buf + ret, module_rc_buf + module_rc_pos, append_count)) {
            pr_info("read_proxy: module append error, totally appended %zd\n", module_rc_pos);
            return ret;
        }
        pr_info("read_proxy: append module %zu\n", append_count);
        module_rc_pos += append_count;
        ret += append_count;
        if (module_rc_pos == (ssize_t)module_rc_len) {
            pr_info("read_proxy: module append done\n");
            free_module_rc();
        }
    }

    return ret;
}

'''
s = s.replace(old_read_proxy, new_read_proxy, 1)

old_read_iter_proxy = s[s.index('static ssize_t read_iter_proxy('):s.index('static bool is_init_rc(')]
new_read_iter_proxy = r'''static ssize_t read_iter_proxy(struct kiocb *iocb, struct iov_iter *to)
{
    ssize_t ret = 0;
    size_t append_count;
    if (ksu_rc_pos && ksu_rc_pos < ksu_rc_len)
        goto append_ksu_rc;
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos < (ssize_t)module_rc_len)
        goto append_module_rc;

    ret = orig_read_iter(iocb, to);
    if (ret != 0) {
        return ret;
    }
    if (ksu_rc_pos >= ksu_rc_len && module_rc_pos >= (ssize_t)module_rc_len) {
        return ret;
    }
    pr_info("read_iter_proxy: orig read finished, start append rc\n");

append_ksu_rc:
    if (ksu_rc_pos < ksu_rc_len) {
        // copy_to_iter returns the number of bytes successfully copied
        append_count = copy_to_iter(KERNEL_SU_RC + ksu_rc_pos, ksu_rc_len - ksu_rc_pos, to);
        if (!append_count) {
            pr_info("read_iter_proxy: append error, totally appended %ld\n", ksu_rc_pos);
            return ret;
        }
        pr_info("read_iter_proxy: append static %zu\n", append_count);
        ksu_rc_pos += append_count;
        ret += append_count;
        if (ksu_rc_pos == ksu_rc_len)
            pr_info("read_iter_proxy: static append done\n");
    }

append_module_rc:
    if (module_rc_buf && module_rc_pos < (ssize_t)module_rc_len) {
        append_count = copy_to_iter(module_rc_buf + module_rc_pos, module_rc_len - module_rc_pos, to);
        if (!append_count) {
            pr_info("read_iter_proxy: module append error, appended %zd\n", module_rc_pos);
            return ret;
        }
        pr_info("read_iter_proxy: append module %zu\n", append_count);
        module_rc_pos += append_count;
        ret += append_count;
        if (module_rc_pos == (ssize_t)module_rc_len) {
            pr_info("read_iter_proxy: module append done\n");
            free_module_rc();
        }
    }
    return ret;
}

'''
s = s.replace(old_read_iter_proxy, new_read_iter_proxy, 1)

old_log = '    pr_info("read init.rc, comm: %s, rc_count: %zu\\n", current->comm, ksu_rc_len);'
new_log = '''    load_module_rc_once();

    pr_info("read init.rc, comm: %s, rc_count: %zu, module_rc: %zu\\n", current->comm, ksu_rc_len, module_rc_len);'''
if old_log not in s:
    raise SystemExit('read init.rc log anchor not found')
s = s.replace(old_log, new_log, 1)

old_fstat = s[s.index('void ksu_handle_vfs_fstat('):s.index('// dead code')]
new_fstat = r'''void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr)
{
    loff_t new_size;
    struct file *file = { 0 };

#ifndef CONFIG_KSU_SUSFS
    if (!ksu_vfs_read_hook)
        return;
#endif

    file = fget(fd);
    if (!file)
        return;

    if (is_init_rc(file)) {
        set_module_rc_len_vfs();
        new_size = *kstat_size_ptr + ksu_rc_len + module_rc_len;
        pr_info("fstat: stat init.rc");
        pr_info("fstat: adding ksu_rc_len: %lld -> %lld (static=%zu module=%zu)", *kstat_size_ptr, new_size, ksu_rc_len, module_rc_len);
        *kstat_size_ptr = new_size;
    }

    fput(file);
}

'''
s = s.replace(old_fstat, new_fstat, 1)
open(p, 'w', encoding='utf-8').write(s)
print('module_rc: patched')
