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
- `bin/loader.elf`
- `bin/userspace.elf`

`make` также генерирует `include/security.skel.h` из BPF-объекта. Для сборки
отдельной части используйте `make bpf`, `make loader` или `make userspace`.

## Запуск

Запустите loader и оставьте его работающим, пока используется CLI. Для
остановки нажмите Ctrl-C:

```bash
sudo ./bin/loader.elf
```

События дописываются в `./bin/module.log`; запускайте loader из корня
репозитория, чтобы файл находился рядом с `loader.elf`.

CLI принимает путь к файлу, имя пользователя или группы, необязательный
параметр `-M` для добавления файла в управляемую map и маску доступа от 0 до 7:

```bash
sudo ./bin/userspace.elf <file> [-G] <name> [-M] <access_vector>
```

## Очистка артефактов сборки

```bash
make clean
```

Причина пустого журнала: make собирает бинарники, но не запускает loader. При первой проверке процесса loader.elf не было.

Провёл временный runtime-тест. Он выявил и помог исправить несколько проблем:

verifier отклонял bpf_d_path в обычных hooks и недоверенный указатель в exec hook;
CO-RE неверно обрабатывал scan->groups;
stat.st_dev в userspace не совпадал с внутренним s_dev ядра, поэтому helper не находил созданный файл в managed_files.
Обновил eBPF_LSM_module.c и security_policy_helper.c. После исправления код собрался через make -B. Предыдущий runtime-тест записал 134 события в module.log, а проверка helper после конвертации dev успешно нашла тестовую managed-запись.

Ограничение проверки: финальный runtime-тест после последней правки пути не завершился — запрос sudo был отменён. Поэтому полный путь в новых записях пока не подтверждён. Loader сейчас остановлен.

После теста в /sys/fs/bpf остались закреплённые карты с тестовыми записями; тестовый файл удалён. До теста каталог был пуст. Если хотите сбросить тестовое состояние, удалите именно эти карты: sudo rm /sys/fs/bpf/managed_files /sys/fs/bpf/acl_records.