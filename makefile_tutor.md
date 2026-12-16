# eBPF LSM module

## Требования

Для сборки нужны `clang`, `bpftool`, `gcc`, `make` и заголовки/библиотеки
`libbpf`:

```bash
sudo apt install clang bpftool gcc make libbpf-dev
```

Ядро должно предоставлять BTF по пути `/sys/kernel/btf/vmlinux`.

## Генерация `vmlinux.h`

Один раз сгенерируйте заголовок с типами ядра из локального BTF:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > include/vmlinux.h
```

Храните файл в `include/`. `make` не генерирует его заново.

## Сборка

Из корня репозитория соберите BPF-объект, skeleton, loader и CLI:

```bash
make
```

Все объектные и исполняемые файлы создаются в `bin/`:

- `bin/eBPF_LSM_module.bpf.o`
- `bin/bpf_loader.elf`
- `bin/bpf_manager.elf`

`make` также генерирует `include/security.skel.h` из BPF-объекта. Для сборки
отдельной части используйте `make bpf`, `make loader` или `make userspace`.

## Запуск

Запустите loader и оставьте его работающим, пока используется CLI. Для
остановки нажмите Ctrl-C:

```bash
sudo ./bin/bpf_loader.elf
```

CLI принимает путь к файлу, имя пользователя или группы, необязательный
параметр `-M` для добавления файла в управляемую map и маску доступа от 0 до 7:

```bash
sudo ./bin/bpf_manager.elf <file> [-G] <name> [-M] <access_vector>
```

## Очистка артефактов сборки

```bash
make clean
```
