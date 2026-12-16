# Запуск eBPF-модуля

Соберите проект:

```bash
make
```

В первом терминале запустите загрузчик с правами root:

```bash
sudo ./bin/bpf_loader.elf
```

Во втором терминале управляйте метками, рубриками и ACL:

```bash
sudo ./bin/bpf_manager.elf --help
```

Для остановки загрузчика нажмите `Ctrl-C`.

Подробная инструкция по сборке находится в [makefile_tutor.md](makefile_tutor.md).
