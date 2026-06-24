#include <linux/binfmts.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Gentoo Overlord");
MODULE_DESCRIPTION(
    "Kernel-space execve redirector for custom x86_64 container baseline");
MODULE_VERSION("0.1");

static const char *qemu_comm = "qemu-x86_64-static";
static const char *qemu_path = "/usr/bin/qemu-x86_64-static";

static struct mnt_namespace *target_mnt_ns = NULL;
static struct proc_dir_entry *proc_file;

static int load_v3_wrapper(struct linux_binprm *bprm)
{
  int ret;

  if (!target_mnt_ns)
    return -ENOEXEC;

  if (!current->nsproxy || current->nsproxy->mnt_ns != target_mnt_ns)
    return -ENOEXEC;

  if (memcmp(bprm->buf, ELFMAG, SELFMAG) != 0) {
    return -ENOEXEC;
  }

  if (!bprm->filename)
    return -ENOEXEC;

  if (strcmp(current->comm, qemu_comm) == 0 ||
      strstr(bprm->filename, qemu_comm)) {
    return -ENOEXEC;
  } else {
    pr_info("gentoo_bunny: handling %s :: %s\n", current->comm, bprm->filename);
  }

  // Replace original elf file with our qemu-x86_64-static binary

  char *original_path = kstrdup(bprm->filename, GFP_KERNEL);
  if (!original_path) {
    pr_err("gentoo_bunny: unable to allocate memory for original_path\n");
    return -ENOMEM;
  } else {
    pr_info("gentoo_bunny: original_path = %s\n", original_path);
  }

  if (bprm->file) {
    allow_write_access(bprm->file);
    fput(bprm->file);
    bprm->file = NULL;
  }

  struct file *qemu_file = open_exec(qemu_path);
  if (IS_ERR(qemu_file)) {
    pr_err("gentoo_bunny: unable to open qemu_path\n");
    kfree(original_path);
    return PTR_ERR(qemu_file);
  }

  bprm->file = qemu_file;
  bprm->filename = qemu_path;
  bprm->interp = qemu_path;

  memset(bprm->buf, 0, BINPRM_BUF_SIZE);
  loff_t pos = 0;
  ret = kernel_read(bprm->file, bprm->buf, BINPRM_BUF_SIZE, &pos);
  if (ret < 0) {
      pr_err("gentoo_bunny: failed to read qemu header\n");
      goto out_err;
  }

  // update arguments

  ret = remove_arg_zero(bprm);
  if (ret < 0) {
    pr_err("gentoo_bunny: remove_arg_zero failed\n");
    goto out_err;
  }

  ret = copy_string_kernel(original_path, bprm);
  if (ret < 0) {
    pr_err("gentoo_bunny: copy_string_kernel original_path failed\n");
    goto out_err;
  }

  bprm->argc++;

  ret = copy_string_kernel(qemu_path, bprm);
  if (ret < 0) {
    pr_err("gentoo_bunny: copy_string_kernel qemu_path failed\n");
    goto out_err;
  }

  bprm->argc++;

  kfree(original_path);

  return -ENOEXEC;

  out_err:
    kfree(original_path);
    return ret;
}

static ssize_t proc_write(struct file *file, const char __user *buffer,
                          size_t count, loff_t *pos) {
  char kbuf[16];
  int pid_val;
  struct pid *pid_struct;
  struct task_struct *task;

  if (count > sizeof(kbuf) - 1)
    return -EINVAL;
  if (copy_from_user(kbuf, buffer, count))
    return -EFAULT;
  kbuf[count] = '\0';

  if (kstrtoint(kbuf, 10, &pid_val) < 0)
    return -EINVAL;

  pid_struct = find_get_pid(pid_val);
  if (!pid_struct) {
    pr_err("gentoo_bunny: PID %d not found\n", pid_val);
    return -ENOENT;
  }

  task = get_pid_task(pid_struct, PIDTYPE_PID);
  if (!task) {
    put_pid(pid_struct);
    return -ENOENT;
  }

  if (task->nsproxy) {
    target_mnt_ns = task->nsproxy->mnt_ns;
    pr_info("gentoo_bunny: SUCCESSFULLY ARMED! Watching Mount Namespace: %p "
            "from PID %d\n",
            target_mnt_ns, pid_val);
  }

  put_task_struct(task);
  put_pid(pid_struct);
  return count;
}

static const struct proc_ops proc_fops = {
    .proc_write = proc_write,
    .proc_lseek = noop_llseek,
};

static struct linux_binfmt v3_wrapper_format = {
    .module      = THIS_MODULE,
    .load_binary = load_v3_wrapper,
};

static int __init bunny_init(void) {
  proc_file = proc_create("gentoo_bunny", 0200, NULL, &proc_fops);
  if (!proc_file) {
    pr_err("gentoo_bunny: Could not create /proc/gentoo_bunny\n");
    return -ENOMEM;
  }

  insert_binfmt(&v3_wrapper_format);

  pr_info("gentoo_bunny: Passive mode loaded. Write container PID to "
          "/proc/gentoo_bunny to arm.\n");
  return 0;
}

static void __exit bunny_exit(void) {
  unregister_binfmt(&v3_wrapper_format);
  proc_remove(proc_file);
  pr_info("gentoo_bunny: Unloaded successfully.\n");
}

module_init(bunny_init);
module_exit(bunny_exit);
