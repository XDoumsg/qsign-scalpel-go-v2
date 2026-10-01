# D15 ART 实施前提与验证边界

本次只读审查 qsign runtime、gonidbg 及 FEKit 9.3.70 静态导出。没有新增 ART API 或修改 emulator kernel/VFS/thread/JNI class model。下列 native 地址仅对应 9.3.70 导出，**没有动态验证这些分支命中，也没有证明检测结果通过**。后续执行前必须核对实际二进制版本、哈希和相对地址。

## 真实入口及阻点

### ART / Java 栈：0x16035C → 0x16C5B0

[16C5B0.c](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/16C5B0.c>) 先获取 JNIEnv，然后调用 `dladdr(*JNIEnv, &info)`，用 `dli_fbase` 进入 `0x16CC9C` 的 ART parser 初始化。初始化通过 [16CD38.c](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/16CD38.c>) 调用 `0x351E60(..., 0, 9889)`；本轮没有还原该解析过程。

仅当 parser 给出有效结果时，后续代码才读取 SDK 属性并在 SDK <= 34 时进入 Java 栈获取路径：`Thread.currentThread()Ljava/lang/Thread;`，优先内部 `VMStack_getThreadStackTrace` 函数指针，否则调用 `Thread.getStackTrace()[Ljava/lang/StackTraceElement;`，再读取 `StackTraceElement.getClassName()` / `getMethodName()`。

[emulator_runtime.go](<../gonidbg/emulator/emulator_runtime.go>) 的 `SetupJNI` 将 JNIEnv 表分配在独立 guest allocation 中，并未提供真实 ART ELF 归属。当前 [host_dladdr.go](<../gonidbg/emulator/host_dladdr.go>) 仅承认实际 live module 地址，因此不能假称该表属于 libart。现有 Java 栈 handler 测试通过不等于上述 parser 入口可达。

### libart / PrettyMethod：0x36B980 → 0x3AF988 → 0x3AFCE0

[3AF988.c](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/3AF988.c>) 在输入非空且长度非零时构造 `libart.so` / `PrettyMethod` 搜索字符串，经导入的 `dl_iterate_phdr` 调用回调 `0x3AFCE0`。这不是直接导入 PrettyMethod 的调用。

[3AFCE0.c](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/3AFCE0.c>) 在间接 `BR X8` 处缺失可用控制流；本轮不能给出精确 mangled symbol、所需 ELF symbol table、ArtMethod 布局或返回 ABI。禁止据 `PrettyMethod` 子串猜一个符号并绑定总成功函数。该 ELF 扫描需要真正映射并参加 loader module / program-header 枚举的 libart；新增无人调用的 Go helper 不能推进 native 分支。

[imports.txt](<../qsign/library/9.3.70/libfekit.so_export_for_ai/imports.txt>) 中可确认的相关导入为 `__system_property_get@@LIBC` 和 `dl_iterate_phdr@@LIBC`，没有 PrettyMethod 直接导入。`0x37F0AC` 另有 libart 名称比较，不能据此推导检测通过条件。

## 既有 VM 能提供什么

[dvm.go](<../gonidbg/dvm/dvm.go>) 已暴露 `Classes()` / `Class.Methods()`，可读取已注册 method 的 ID、name、signature、static 及所属 class。ID 是从 `0x70000001` 开始分配的 opaque handle，不能直接解释为 native ArtMethod 指针。

下一步实施必须先确定 native 如何获得 method identity，再接已有 VM metadata：只解析已存在的 method；未知 ID、错误 signature、无 VM metadata 必须返回明确不支持。不能通过创建 class/method 补全一个原本不存在的查询对象，也不能将成功格式化 metadata 解释为存在完整 ART runtime。

需要先完成的 substrate 工作：

1. 核对实际 9.3.70 样本与地址，记录入口 PC/LR、parser 状态、SDK gate 和回调参数。
2. 还原 `0x3AFCE0` 的实际符号匹配与调用约定，以及 `0x351E60` 的 ART parser 需求。
3. 确定匹配 Android/API 版本的 libart ELF / JNI 表归属、真实动态符号与程序头。如果目标依赖原生 ART 内部状态而现有 VM 无法提供，明确报告不支持；不要伪造一个只为通过扫描的 module。
4. 在已确认可调用的入口处桥接 VM method metadata，验证成功解析、未知 method、异常地址和 ABI 写出失败四类结果。

这些前提涉及 loader/ART substrate，超出本轮 runtime ART 文件权限范围，因此没有实现 unused API。

## verifiedboot 与模块查询的一致性

[382028.c](<../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/382028.c>) 的 `0x382028` 由 `0x36B940` 调用。只有 `off_74DD70` 存在且 flag 7 开启，才读取 `ro.boot.verifiedbootstate`；读取长度 >= 1 且值不含 `green` 时，调用 `0x3822EC(0x987E02D490DEADD9)`。函数末尾总返回 0，故 **返回 0 不能充当 verifiedboot 通过标记**。缺失属性会跳过检查，不表示 verified boot 已被证实。

现有 [runtime PropertyProvider](<../qsign/internal/runtime/qsec_methods.go>) 与 [Dtc propValue](<../qsign/internal/jni/handlers_dtc.go>) 都读取 [profile AndroidProperties](<../qsign/internal/profile/runtime_controls.go>)；二者对该键均提供配置值 `green`。它是 synthetic compatibility profile 值，不是密码学验证结果。本轮未发现两个 consumer 的值不一致，因此没有修改。未知键在 native property provider 中不命中，`__system_property_get` 返回 0；JNI consumer 抛 unsupported。native property getter 当前忽略 guest 内存读写错误，失败写入仍可能返回长度；该项属于 emulator 实现，未修改。

现有 dladdr 与 module 地址检查基于真实 live module。未命中 libart 不能等价于检测通过。通用 unresolved symbol 路径仍存在风险：[emulator_runtime.go](<../gonidbg/emulator/emulator_runtime.go>) 的 `resolveSymbol` 会制造 stub 并返回 true，stub 执行时将 X0 置 0。根据函数 ABI，0 可能被消费方解释为成功。当前未找到 ART 专用 always-success stub；通用路径不在本轮编辑范围，不应把其返回值用于 D15 验收。

## qvmp 虚拟化：回调语义无法静态还原（本轮独立复核）

上面 §"libart / PrettyMethod" 记录的阻点——"`0x3AFCE0` 在间接 `BR X8` 处缺失可用控制流"——本轮给出了原因，并已独立复核：

1. **该函数属于腾讯自研 qvmp 虚拟化区，不是普通编译代码。** 二进制 `.dynsym` 中存在四个 qvmp 解释器符号（`libfekit.so` 已 strip，故 `nm` 无输出，须用 `nm -D`/dynsym 读取）：

   ```text
   00000000003a93ac T _arm64_qvmp_interpreter_default
   00000000003a96d0 T _arm64_qvmp_interpreter_int32
   00000000003a9790 T _arm64_qvmp_interpreter_double
   00000000003a9850 T _arm64_qvmp_interpreter_float
   ```

   `0x3AFCE0` 落在 `_arm64_qvmp_interpreter_float`(0x3a9850) 之后，即处于 qvmp 虚拟化代码区。

2. **控制流被完全扁平化。** `[0x3afce0, 0x3b3000)` 区间经独立统计为 **恰好 3272 条指令**，其中 `mov/movz` 654、`movk` 315、`cmp` 364、`b.eq` 族 87、`BR` 115。形态为 `mov w0,#imm16 / movk w0,#imm16,lsl#16 / cmp / b.eq` 的**层层嵌套二分派发**配合 `BR X8` 间接跳转——这是 qvmp 字节码解释器的 handler 派发树，不是编译器输出的函数体。

   复核方式可重算：读 ELF 中 `SHF_EXECINSTR` 的 `PROGBITS` 段，`0x3afce0` 落在 `addr=0x684a0` 的执行段内，按 4 字节定长解码计数。（该区间 3272 与 movk/cmp/b.eq 计数均可由脚本复现。）

3. **该二进制不是 VMProtect**——本轮按 VMProtect 检测方法论逐项打分，而非仅凭印象排除：

   | 启发式 | 若为 VMProtect 的预期 | 实测 | 命中 |
   |---|---|---|---|
   | 节名 `.vmp0/.vmp1/.VMP` | 存在 | **无** | 否 |
   | UPX 伪装节名 | 可能出现 | **无** | 否 |
   | 导入稀少 + `dlsym` 批量解析 | <10 个导入、开机 100+ `dlsym` | **231 个导入、仅 1 个 `dlsym`** | 否 |
   | 字符串贫乏 | 极少可读串 | **30,845 条** | 否 |
   | RWX 段 / WAX 节 | 常见 | **无**（`.text` 为 `r-x`，数据节 `rw-`） | 否 |
   | 压缩解包导入 `uncompress`/`inflate` | 作为导入出现 | **静态链接进二进制**（见下） | 部分 |
   | `jmp reg` 型派发密度 | 全局大量间接跳转 | 全 `.text` 仅 0.318% | 否（全局） |
   | 同上，仅限 qvmp 区 | 该区应密集 | **3.5%**（3272 条中 115 条 `BR`） | **是（局部）** |

   `.vmp` 节名这一判定性条件不满足，故**不是 VMProtect**；仅"局部密集间接派发"一项命中，属方法论中"可能是其它虚拟化器"的情形，与腾讯自研 `qvmp` 相符。

   一处需更正的表述：`crc32_*` 与 `inflate*` **不是导入，而是静态链接进本二进制**（`nm -D --defined-only` 可见 `crc32`@`0x3b7568`、`inflate`@`0x3b7e64` 等为已定义符号）。"压缩+校验+虚拟化"的组合判断不变，但"导入"一词不准确。

### 由此确立的边界

- `PrettyMethod` 的**扫描意图**已有确证（搜索字符串可独立复算），但**回调函数体 `0x3AFCE0` 的语义必须经 qvmp 去虚拟化才能还原**；静态阅读无法得出符号匹配与返回 ABI。
- 因此上文禁止项继续有效且更明确：**禁止据 `PrettyMethod` 子串猜一个符号并绑定总成功函数。**
- **去虚拟化 qvmp 是独立的大型工程**（handler 表提取、字节码抽取、语义映射、逐版本地址核对），不属于 D01–D16 收尾范围，本轮**不实现、不伪造模块、不猜符号**，仅记录取证与边界。

## 定向验证

本轮未增加或修改测试，运行了现有相关测试：

```text
# qsign module
 go test ./internal/profile ./internal/jni -run '^(TestAndroidProperties|TestDtcGetPropSafeUsesProfileAndDiagnostics|TestSignStackTraceUsesKotlinVersionClassBranch|TestStackTraceRejectsUnknownCallLikeKotlin)$' -count=1
# gonidbg module
 go test ./emulator -run '^(TestDladdrStructureAndNoHostPath|TestModuleForAddressHonorsLiveSegments|TestD05ModuleIdentityConsistent|TestModuleSymbolRanges)$' -count=1
```

两组均通过；其中已有测试证明未知 dladdr 地址不被宣称命中、未知 Java 栈场景拒绝、profile/Dtc 属性契约成立。这些都是组件验证，不是 9.3.70 native branch 动态覆盖。

先前执行 `go test ./internal/runtime ./internal/profile ./internal/jni` 时 runtime/JNI 包通过，但 profile 的既有 `TestRuntimeUIDMatchesUnidbgShape` 失败：期望 `10106`，实际 `10272`。测试仍期待 epoch 推导旧 UID，而当前 `RuntimeUID` 忽略 epoch；与 ART/verifiedboot 无关，已通知父 agent，没有越权修改。
