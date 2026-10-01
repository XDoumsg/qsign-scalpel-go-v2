# D15 进度：ART 与静态检查动态覆盖审计

审计时间：本次 D15 会话（并行工作区快照）  
范围：只读审计，唯一新增文件为本报告。**本轮未实际执行 native ART/静态检测动态实验或签名复验**；历史日志仅作历史证据。未调用 Ghidra，未修改源码，未执行 native build，未修改主进度文档，未 git 提交。

## 结论

D15 本轮完成了静态入口、版本地址和已有动态日志的核对，但没有完成 ART/静态检查的动态覆盖验收。现有证据足以确认 9.3.70 导出中存在 ART/Java 栈、libart/PrettyMethod、verified boot、模块扫描和 maps/dladdr 一致性逻辑；不能证明这些 native 分支在本轮样本中实际命中，也不能把 sign 成功或 `ok=true` 解释成检测通过。

## native 地址与版本匹配

目标版本是配置和样本中的 `9.3.70`。实际文件 `qsign/library/9.3.70/libfekit.so` 的只读核对结果：

- ELF64 AArch64，`e_machine=183`。
- 文件长度：7,635,124 字节。
- SHA-256：`94164aaf1c56ac91fa642894e68b6e68551ab7b7163936115549062751d13c12`。
- 导出目录由 `libfekit.so_export_for_ai/AGENTS.md` 标记为 legacy 模式、6810 个函数；导出函数头和内存分片均使用同一套相对地址。
- 将 ELF 的 PT_LOAD 文件字节与导出 `memory/` 分片逐项比较，以下入口各取 64 字节均完全匹配：
  - `0x16C5B0`：ART/Java 栈采集入口。
  - `0x3AF988`、`0x3AFCE0`：libart/PrettyMethod 相关的间接 `dl_iterate_phdr` 路径及回调。
  - `0x382028`、`0x3822EC`：verified boot 条件和异常上报调用。
  - `0x381CD0`、`0x381594`、`0x3818F4`、`0x381DE8`：模块扫描、phdr 遍历、maps 处理和异常上报。
  - `0x381618`：SDK >= 24 时的 `dladdr` 基址/路径一致性检查。
  - `0x37F0AC`：`libart.so` 名称参与的分支。

这仅证明 11 处入口抽样与当前 9.3.70 ELF 内容相符，不是整个导出目录或反编译结果的全量校验，也不能追溯历史运行所用 so 哈希。第一段 PT_LOAD 为 vaddr=0、file offset=0、filesz=0x72fd54（RX）；第二段为 vaddr=0x731898、file offset=0x730898、filesz=0x16c08、memsz=0x28220（RW）。上述入口均位于第一段，所以本次入口抽样的 ELF 虚拟地址恰与文件偏移相等。将来换算运行时 PC 仍需该次运行的真实 load bias，不能套用历史固定 base。

此外，[memcpy hook](<../qsign/internal/runtime/detection_buffer_trace.go:380>) 使用固定 `0x9af108` 偏移，超过本样本 PT_LOAD 末端 `0x759ab8`；因此不能直接视作当前 9.3.70 的有效捕获点。此处仅记录地址不匹配风险，没有安装或修改 hook，也没有把 hook 缺失认定为新版无 Detection 的唯一原因。

## 静态入口核对

- `0x16C5B0` 通过 `dladdr`、SDK 属性和 Java `Thread.currentThread()` 获取栈；优先 VMStack 路径，否则调用 `Thread.getStackTrace()`，再读取 `StackTraceElement.getClassName()` 与 `getMethodName()`，拼接类名和方法名。源码中还保留 `parse_libart.cpp` 日志字符串。
- `0x3AF988` 解码 `libart.so`/`PrettyMethod` 相关字符串，调用 `dl_iterate_phdr`；`0x3AFCE0` 是间接控制流回调，具体判定仍未从导出中完整还原。
- [0x382028](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/382028.c:27>) 首先要求 `off_74DD70` 非空、以参数 7 查询所得值最低位为 1，再要求属性读取成功且 verified boot 字符串不包含解码后的 `green`，才调用 `0x3822EC(0x987E02D490DEADD9)`。这是条件分支和调用参数的静态事实，不是本轮命中证据。[0x3822EC](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/3822EC.c:11>) 继续调用 `sub_37329C(&unk_671254, 0x4B04, a1, off_735890)`；这些参数尚不能命名为具体业务结果字段或 mask 位。
- [0x381CD0](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/381CD0.c:22>) 要求 a1 非零、`off_74DD70` 非空且参数 6 的查询值最低位为 1，才遍历 phdr、扫描 maps；聚合变量 s 非零后调用 `0x381DE8(0x9068E2D490DEADD9)`。[0x381DE8](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/381DE8.c:11>) 继续调用 `sub_37329C(&unk_66C6F8, 0x4B59, a1, off_735850)`，结果字段仍未解出。既有审计记录 0x3818F4 处理 `.so`/`(deleted)` 等路径，本轮核对其入口字节，未重新完整审计函数体。[0x381618](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/381618.c:45>) 要求 SDK>=24、dladdr 成功、dli_fbase 等于输入地址，且路径满足空参数/空名字/非绝对路径/字符串相等等条件之一时返回 1；不是无条件严格比较所有路径。

## 已有动态日志

### Java 栈路径

`/tmp/qsign-9370-base.txt` 包含实际 JNI 记录：

- `java/lang/Thread.currentThread()` 成功返回对象。
- `GetMethodID java/lang/Thread.getStackTrace()[Ljava/lang/StackTraceElement;` 多次成功。
- `CallObjectMethodV java/lang/Thread->getStackTrace()` 多次成功返回数组。
- 后续读取 `StackTraceElement.getClassName()` 和 `getMethodName()`，并有非空数组长度记录。

这证明 Java 栈接口在历史日志中曾被调用。尤其需要注意：该日志第 10–12 行同一 base=0x1840c000 同时出现 span=0x75a000/exports=2043 和 span=0xa34000/exports=2030，两种库布局混在同一文件；不能仅凭文件名把这些 JNI 调用归于当前 9.3.70。JNI 行缺少调用 PC/LR、版本哈希和 `0x16C5B0` 命中标记，因此不能证明该 ART 解析函数、`VMStack_getThreadStackTrace` 分支或 PrettyMethod 分支被调用。

### maps / 模块扫描

[/tmp 中的 syscall 日志](</tmp/qsign-9370-syscalls.log:659>) 第 659/4471 行记录两次打开 `/proc/self/maps`，分别成功返回 fd=3/fd=9；同时记录的 errno=2/38 不能推翻正数返回值，不应误记为打开失败。线程分别为 fiber2/tid=20021 和 fiber7/tid=20026，PC/LR 均属于 libc 包装路径。这证明样本对 maps 有 syscall 级访问，但没有证明 `0x381CD0`/`0x3818F4` 的 native 扫描链命中，也没有记录扫描结果、异常路径或 `0x9068E2D490DEADD9` 上报。

对 `/tmp/qsign-*.log` 的关键词搜索未发现 `libart`、`PrettyMethod`、`verifiedboot`、`parse_libart`；这只是指定日志集合中的搜索结果，不证明运行中不存在相关操作。在本轮实际检查的日志片段和结果 JSON 中，没有建立目标 native 地址、上报参数与分支结果字段之间的关联。

### sign 结果

已有 `/tmp/qsign-dynarmic-9.3.70-round69.json` 和 `/tmp/qsign-hypervisor-9.3.70-round69.json`：

- 两者 `ok=true`。
- sign/extra/token 长度分别为 256/177/12 字节。
- debug 字段只有 feBound 输入摘要和随机读取记录；没有检测命中明细。

这只能作为样本可完成签名的运行记录，不能作为 D15 检测覆盖或检测通过证据。

## 当前实现相关观察

- `qsign/internal/jni/handlers_java.go` 为 `sign`、`energy`、`initUin` 预置了固定的 `StackTraceElement` 序列，并在未知调用场景抛出不支持异常。该实现解释了 JNI 日志中的成功栈接口，但不等于 native ART/libart 兼容性已验证。
- profile 中存在 `ro.boot.verifiedbootstate=green` 配置值，但本轮没有 verified boot native 分支的动态调用或结果字段日志。不能从 fixture 值推导检测分支结果。
- 现有 `/proc/self/maps`、dladdr、phdr 相关实现和测试属于跨接口基础设施证据；它们不自动覆盖静态 native 检查器的调用链。

## 测试

按仓库默认 Go 模块测试入口运行，并设置 `CGO_ENABLED=0` 以避免 native 编译：

- `env GOFLAGS= CGO_ENABLED=0 go -C gonidbg test ./...`：退出码 0，通过。
- `env GOFLAGS= CGO_ENABLED=0 go -C qsign test ./...`：退出码 1，失败来自工作区已有画像/运行时 fixture 不一致：
  - `qsign/internal/profile/TestRuntimeVFSDefaults` 期望 `Uid: 10281`，当前 `RuntimeProcStatus` 输出 `10272`。
  - `qsign/internal/runtime/TestFileResolverMigratedKotlinContentPaths` 同样期望 `10281`，实际输出 `10272`。

本轮没有修复上述失败：相关 runtime_controls/profile 源码在本轮开始时已有他人变更，失败测试属于同一画像契约；本轮不声称测试文件本身也被他人改动。D15 是只读审计，建议交由 D09 归属任务处理。没有运行 native build，也没有执行需要 native 后端的签名复验。

## 剩余限制与建议

1. 需要带有 native PC/返回值/线程/版本哈希的动态 trace，才能把 `0x16C5B0`、`0x3AF988`、`0x382028`、`0x381CD0` 等静态入口升级为动态可达证据。
2. 需要对 verified boot 属性、maps 内容、模块路径、`dladdr` 返回值和上报字段做单变量对照，才能判断条件分支及结果字段；本轮未伪造这些实验。
3. 需要确认当前日志是否来自同一版本、同一 so 哈希和同一引擎矩阵；`/tmp/qsign-9370-base.txt` 的库加载记录与 JNI 记录足以支持接口观察，但缺少 native 函数命中关联。
4. qsign 两项默认测试失败的 fixture 归属存在并行变更冲突风险。本轮只报告建议，不写入修复；应由变更归属明确的任务统一决定 `10272`/`10281` 的期望值后再改测试或实现。

本文件只记录本轮审计和证据边界；未更新 `docs/project-progress.md`，未改变 D15 状态为已验收。
