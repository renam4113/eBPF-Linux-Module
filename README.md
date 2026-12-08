# eBPF LSM module

## Требования

Для сборки нужны `clang`, `bpftool` и заголовки `libbpf`:

```bash
sudo apt install clang bpftool libbpf-dev
```

## Генерация `vmlinux.h`

Из корня проекта создайте заголовок с описанием типов ядра из локального BTF:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```

Файл `vmlinux.h` нужен для сборки и не должен генерироваться заново при каждом запуске модуля.

## Сборка BPF-модуля с помощью clang

На x86_64 выполните:

```bash
mkdir -p build
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 \
  -I. -I/usr/include/x86_64-linux-gnu \
  -c eBPF_LSM_module.c -o build/eBPF_LSM_module.bpf.o
```

для userspace необходимо сгеренерировать sceleton на основе ...bpf.o файла

```bash
bpftool gen skeleton eBPF_LSM_module.bpf.o > security.skel.h
```