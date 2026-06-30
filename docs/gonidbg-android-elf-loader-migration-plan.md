# gonidbg AndroidElfLoader 迁移计划

> 说明：`gnidbg` 已废弃，后续迁移只以 `gonidbg` 为目标实现。KQUnidbg 的 `AndroidElfLoader.java` 只作为行为对照来源。

## 1. 背景与目标

`KQUnidbg/unidbg/.../AndroidElfLoader.java` 集中了 Android 进程装载的关键语义：TLS/auxv 初始化、`dlopen` / `dlsym` / `dlclose`、ELF 段映射、重定位、`DT_INIT` / `init_array`、`JNI_OnLoad`、`mmap` / `brk` / `mprotect`、`errno`、虚拟模块和 hook 解析。

`gonidbg` 已经具备大部分底座能力，但这些语义分散在 `emulator`、`internal/loader`、`internal/kernel`、`internal/vfs`、`dvm` 和 host function 里。迁移目标不是再造一个 `AndroidElfLoader` 类，而是把这些行为收敛到 `gonidbg` 的现有分层里，并补齐 loader 级兼容点。

成功标准：

- `gonidbg` 能按 KQUnidbg 的顺序启动 bionic、TLS、auxv、目标 so、init 函数和 `JNI_OnLoad`。
- `gonidbg` 能覆盖 qsign 需要的依赖解析、符号解析、syscall/VFS、JNI/JavaVM、`mmap/brk/mprotect` 语义。
- 关键 trace 和 qsign smoke 输出与 KQUnidbg 对齐到可比较的程度。

## 2. 范围与非目标

### 本次范围

- 装载器启动流程
- ELF 解析、段映射、重定位、init 函数
- `dlopen` / `dlsym` / `dlclose` 兼容面
- TLS / auxv / `/proc/self/auxv`
- `mmap` / `brk` / `mprotect` / `errno`
- loader 级 hook 与虚拟符号解析
- qsign smoke 验证

### 非目标

- 不迁 `gnidbg`
- 不做 ARM32
- 不补完整 syscall 表
- 不把所有 unidbg 边角行为一次性做完
- 不重写现有 `gonidbg` 的 backend / DVM 结构

## 3. 现状映射

| KQUnidbg 语义 | gonidbg 现状 | 结论 |
|---|---|---|
| `initializeTLS()` | `emulator.New()` + `installAuxv()` + `vfs.NewWithProfile()` + `kernel.Context` | 已有主骨架，需继续校准细节 |
| `loadInternal()` | `loader.Parse()` + `img.Apply()` + `LoadModule()` | 已有装载链路，需补依赖递归和 init 细节 |
| `dlopen()` | `LoadLibrary()` | 有等价入口，但 public 语义还可收敛 |
| `dlsym()` | `Sym()` + `resolveSymbol()` | 有基础能力，缺 RTLD_DEFAULT / environ / hook 兼容细节 |
| `dlclose()` | 暂无明确公开对应 | 需要补 refcount / unload 语义 |
| `mmap2()` / `brk()` / `mprotect()` | `memory.Space` + `internal/kernel` | 已覆盖主体，需补 loader 级 file-backed / MAP_FIXED 细节 |
| `loadVirtualModule()` | host function / Replace / special symbols | 语义分散，建议梳理成统一虚拟符号层 |

## 4. 迁移原则

1. 以行为对齐，不以类名对齐。
2. loader、syscall、VFS、DVM 分层不互相穿透。
3. 先补 qsign 真实会走到的路径，再补低频边角。
4. 旧 `gnidbg` 只作历史参考，不再推进。
5. 每一阶段都要有可执行的 smoke 或单测验收。

## 5. 分阶段实施

### Phase 0: 冻结基线

目标：明确当前 `gonidbg` 的行为边界和 qsign 验证入口。

任务：

- 固定当前 qsign smoke 基线。
- 对照 `AndroidElfLoader.java` 列出方法级映射。
- 标记已实现、部分实现、缺失项。

验收：

- 有一份稳定的对照表。
- 有一组可重复的 smoke 命令。

### Phase 1: 启动与 TLS/auxv 对齐

目标：把 `AndroidElfLoader.initializeTLS()` 的关键行为稳定到 `gonidbg`。

任务：

- 校准 stack / TLS / `TPIDR_EL0` 初始化。
- 校准 `AT_SYSINFO_EHDR`、`AT_RANDOM`、`AT_EXECFN`、`AT_PLATFORM`、`AT_BASE` 等 auxv 项。
- 确认 `environ`、`/proc/self/auxv`、`getauxval()` 一致。
- 保留 `stdin` / `stdout` / `stderr` 打开顺序和启动环境变量。

验收：

- `gonidbg` 启动后 auxv 内容可读、可测。
- qsign startup 不因 TLS/auxv 缺失提前失败。

### Phase 2: ELF 装载与依赖解析

目标：把 `loadInternal()` 的装载语义收敛到 `LoadModule()` / `LoadLibrary()`。

任务：

- 保持 `PT_LOAD` 映射、权限、重定位和 init 函数执行顺序稳定。
- 补齐 `DT_NEEDED` 递归加载和已加载模块复用。
- 补齐 `DT_INIT` / `DT_INIT_ARRAY` / `DT_PREINIT_ARRAY` 的顺序语义。
- 梳理 `resolveSymbol()` 的符号优先级。

验收：

- 目标 so + 依赖库能按 KQUnidbg 顺序加载。
- `JNI_OnLoad` 前的 init 路径可重复。

### Phase 3: `dlopen` / `dlsym` / `dlclose`

目标：让 loader 具备 KQUnidbg 同级的动态链接器边界。

任务：

- 补公开的 `dlopen` 兼容接口，必要时保留 `LoadLibrary()` 作为内部实现。
- 支持 `RTLD_DEFAULT`、`environ`、已加载模块命中。
- 增加 `dlclose` 的引用计数和卸载路径。
- 把虚拟模块/虚拟符号整理成统一的 registry。

验收：

- 同一符号在多模块场景下可稳定解析。
- 重复加载 / 释放不会破坏已加载模块状态。

### Phase 4: `mmap` / `brk` / `mprotect` / errno

目标：对齐 Java loader 的内存语义和保护规则。

任务：

- 保持 `MAP_FIXED`、匿名映射、文件映射的分支语义。
- 保持 `mprotect` 对模块区的执行权限检查。
- 保持 `brk` 的增长 / 收缩行为。
- 确保 errno 写入 TLS 偏移稳定可测。

验收：

- 关键 syscall trace 与 KQUnidbg 对比没有结构性偏差。
- qsign 不会因内存保护/errno 语义出现新错误。

### Phase 5: Hook 与特殊符号

目标：把 `HookListener` / `libdl` / 系统属性这类 loader 级扩展收敛清楚。

任务：

- 明确 `resolveSymbol()` 中的 hook 优先级。
- 将 `dlopen`、`dlsym`、`dladdr`、`dl_iterate_phdr`、`android_dlopen_ext` 等特殊符号统一到一层处理。
- 保留 `__system_property_get/read/find`、`getauxval()`、`pthread_create()` 等 host 函数。

验收：

- 特殊符号不会散落在多个包里互相抢优先级。
- hook 行为可解释、可测试。

### Phase 6: qsign 验证与收尾

目标：以 qsign smoke 为最终验收。

任务：

- 跑 9.1.16 和 9.1.55 smoke。
- 对比 `sign`、`extra`、`token`、`packets`、`Detection`。
- 记录仍然不一致的点，拆成下一轮最小任务。

验收：

- smoke 能跑通。
- 关键差异点能明确归因到具体 loader / syscall / VFS / JNI 行为。

## 6. 关键缺口清单

当前优先补齐的缺口：

- `dlclose` / refcount / unload
- `DT_NEEDED` 递归装载的显式收敛
- `dlsym` 的 `RTLD_DEFAULT` 和 `environ`
- loader 级虚拟符号注册
- file-backed `mmap2` 与 MAP_FIXED 细节
- loader 级 hook 优先级梳理

## 7. 风险

- `dlclose` 一旦实现不稳，容易影响已加载模块的全局符号表。
- file-backed `mmap2` 和模块地址冲突容易引入隐蔽回归。
- `HookListener` 优先级如果不统一，会让同一符号在不同路径出现不同结果。
- qsign 的最终差异往往不是 loader 单点，而是 loader + syscall + 随机数 + VFS 联合作用。

## 8. 实施建议

1. 先做 Phase 1 和 Phase 2，别急着扩面。
2. 每阶段只改一层主职责，避免 loader、kernel、vfs 一起动。
3. 先以 `libc.so` / `libm.so` / `libdl.so` + `libfekit.so` 这条 qsign 主链验收。
4. 所有新行为都加到 `gonidbg` 的现有包里，不再新起废弃架构。

