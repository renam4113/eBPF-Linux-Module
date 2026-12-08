// 1. Получаем task_struct текущего процесса
struct task_struct *task = (struct task_struct *) bpf_get_current_task();
if (!task) return NULL;

// 2. Получаем указатель на files_struct
struct files_struct *files = (struct files_struct *) BPF_CORE_READ(task, files);
if (!files) return NULL;

// 3. Получаем таблицу файловых дескрипторов
struct fdtable *fdt = (struct fdtable *) BPF_CORE_READ(files, fdt);
if (!fdt) return NULL;

// 4. Получаем массив указателей на struct file
struct file **fd = (struct file **) BPF_CORE_READ(fdt, fd);
if (!fd) return NULL;

// 5. Получаем struct file для нужного дескриптора
struct file *f = (struct file *) BPF_CORE_READ(fd[fd_num]);
if (!f) return NULL;

// 6. Наконец, получаем inode из struct file
struct inode *inode = (struct inode *) BPF_CORE_READ(f, f_inode);
// Теперь можно читать поля inode, например: BPF_CORE_READ(inode, i_ino)
