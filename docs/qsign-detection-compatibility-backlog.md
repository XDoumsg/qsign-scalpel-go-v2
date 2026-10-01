# QSign 检测兼容性收尾清单

## 目标与边界

把当前可运行但语义不完整的 Android/ARM64 模拟环境逐项补齐，优先处理 9.3.70 sign 实际调用及二进制静态存在的检查入口。依据：[潜在检测面审计](<reference/QSEC_POTENTIAL_DETECTION_SURFACE.md>)。

不以强改检测 mask、删除检查或伪造测试结果作为修复。历史参考兼容行为不一定符合真实 Linux；更改前记录差异并验证现有 sign 路径。测试通过只能证明覆盖场景，不能宣称所有检测通过。

## 状态与验收

用户最新要求（第87轮后）：先完成D01–D16全部剩余实现，再统一验收。实施阶段只做必要的针对性开发测试，不逐小项重复完整native/sign矩阵，不把开发测试通过标成最终验收；既有验收记录仅为历史证据。截至第108轮，JNI类型/对象数组、VFS身份/目录基本生命周期、线程/信号/有限等待、私有文件mremap及I/O错误处理已有开发实现；真实共享映射、CPU/资源计数、ART动态覆盖等剩余项仍未完成，模型限制不能替代完整实现。

状态按子项记录：待开始 / 进行中 / 实现完成待集成 / 部分已验收 / 已验收 / 有明确阻碍。

总表实现进度已同步至第108轮；历史统一验收记录截至第87轮。第88轮起新增修改仅完成开发测试，待全部实现后统一验收。括号内列出已验证范围和未完成项；“部分已验收”不等于整项完成。“已验收”仅适用于明确声明的模拟模型。每轮必须同时更新总表和推进日志，不能只追加日志。不得把签名成功或旧版mask不变解释为所有检测分支通过。

通用验收：有真实错误条件和输出结构测试；相关模块测试通过；全部实现后统一执行Unicorn、Dynarmic、Hypervisor三后端native回归与sign验证；9.1.16预期长度[76,176,12]、mask为01180000000000ff000502000000；9.3.70预期长度[256,177,12]且无Detection mask对象；记录原始 Detection、sign/extra/token 是否产出及退出/超时情况。运行基线应记录版本、引擎、输入、epoch/随机配置，不能直接比较本来具有随机性的整份签名。

## maps 发布策略（第84轮）

默认不再发布捕获的 Android maps fixture，而由 gonidbg 生成实际 guest 映射。`QSIGN_LIVE_MAPS` 未设置、为空、为 `1` 或其他非 `0` 值均走实时模式；只有精确 `QSIGN_LIVE_MAPS=0` 使用旧 fixture，供诊断兼容。这里的实时数据不是宿主进程 maps。请在启动前设置该变量，不要在运行中改变。第88–90轮已补普通文件和显式guest-path loader的稳定inode及deleted状态；device号、未注册路径与目录身份仍有限制，不等同完整 Linux 文件身份语义。

## 优先队列

| ID | 项目 | 当前状态 | 工作与验收条件 |
|---|---|---|---|
| D01 | times(153) / setsockopt(208) | 已验收（setsockopt限本地选项模型） | 修正ARM64编号、名称与注册；实现times写回32字节tms与tick返回；检验错误指针、单位和符号；setsockopt另列实际语义，不能误保留153 |
| D02 | clock_gettime / gettimeofday / getrusage | 部分已验收（时钟域/输出边界/coarse分辨率；第81轮跨接口零CPU契约）；第104轮补nil backend、rusage 144字节边界及负非零Epoch一致性，开发测试通过；**第111轮接入真实guest工作量计数并驱动PROCESS/THREAD CPU时钟、times()与getrusage ru_utime（unicorn=精确指令数、dynarmic=cycle模型；hypervisor无法观测指令，明确保持零模型而非编造），桩测试+三后端端到端真实执行测试均通过（unicorn 1003 instructions、dynarmic 1004 cycles）；第111轮二补修复线程归属缺陷：guestCPUMeasurements 原以查询者 tid 结算待记工作量（谁先读时钟谁被计费），改为记录 running 线程并新增 ChargePendingWork 结算，主线程启动时登记；该缺陷经负控暴露并修复；第111轮三补新增 guest 级 SVC 测试，由真实 svc #0 发起 clock_gettime(CLOCK_PROCESS/THREAD_CPUTIME_ID=2/3)、times(153)、getrusage(165)，实测 unicorn 1.005µs/1.008µs、dynarmic 1.004µs/1.008µs，40ms 真实宿主空转期间账目不变；并修正启动登记误用未解析 cfg.Pid（未设置时为 0，即虚构线程0）导致真实线程 CLOCK_THREAD_CPUTIME_ID 读回 0 的问题**；按资源类型细分的rusage字段（maxrss/缺页/nvcsw等）与ru_stime仍无测量，保持0 | 区分实时/单调/进程CPU/线程CPU/boottime；明确guest计时模型与epoch行为；非法clock及输出指针错误；资源统计不能把墙钟同时填入utime/stime |
| D03 | mincore | 已验收（映射即驻留模型） | 页对齐、范围溢出、未映射区、vec写回、长度向上取页；明确模拟页驻留模型，不声称具备真实内核回收；测试映射/unmap前后行为 |
| D04 | mmap/mprotect/munmap/madvise | 部分历史验收；第89–92轮新增匿名单区间mremap、分配失败回滚与AS限制，开发测试通过、待统一验收；第105轮私有文件mremap shrink/grow/MAYMOVE、offset/inode保留、EOF零填充及失败回滚定向测试通过；fixed/DONTUNMAP/old_size0仍明确不支持；**第111轮完成三后端真实共享映射：MAP_SHARED/MAP_SHARED_VALIDATE经真实backing/alias让多映射共享同一物理页（unicorn uc_mem_map_ptr、dynarmic ptbl共享页引用计数、hypervisor g_pages按IPA共享），unmap与msync真实写回文件，匿名shared与非法sharing位仍拒绝；alias/ownership/回写定向测试三后端通过。运维注记：hypervisor 重新构建后必须重新 codesign（com.apple.security.hypervisor），否则 hv_vm_create 返回 0xfae94007(HV_DENIED)，表现为“签名失败”实为权限缺失**；文件SIGBUS、完整事务性回滚与MS_INVALIDATE真实语义仍未完成 | flags、文件映射、权限、对齐、范围、部分unmap、DONTNEED等；Space记录与backend一致；验证各引擎真实访问权限，保留历史回归证据 |
| D05 | 模块映射一致性 | 第88–90轮已实现普通文件及显式guest-path loader的inode/deleted桥接，开发测试通过、待统一验收；原maps/dladdr/phdr有历史验收；未知路径身份、真实device号、存活调用longjmp清理待补 | 对照maps、dladdr、dl_iterate_phdr、ELF文件、实际映射；确认固定fixture和实际loader冲突及兼容策略；测试native跨接口核对条件 |
| D06 | TLS/errno隔离 | TLS/errno核心有历史验收；第88–91轮已实现线程型raw clone上下文/TLS及bionic64 pthread属性、用户栈/guard，开发测试通过、待统一验收；完整pthread/clone ABI仍有边界 | 每fiber独立TLS/errno，正确保存TPIDR；线程间错误状态不互串；保留主线程与libc布局需求 |
| D07 | JNI关键语义 | 部分历史验收；第88轮已实现接口元数据/DEX接口、数组协变、对象数组类型检查、显式primitive身份，开发测试通过、待统一验收；第94–96轮补当前常用内建类父链/接口默认元数据及继承/数组/显式覆盖回归，开发测试通过；完整boot类库、classloader、其他API、weak GC与失败组合待补 | 首先统一异常状态、类型关系、UTF16/ModifiedUTF8和A/V参数；再引用生命周期/数组；用真正不同输入检验而非只测返回常量 |
| D08 | 随机源 | 第88轮已实现per-emulator统一随机源、AT_RANDOM/getrandom/随机设备共享、显式seed推进流与熵错误传播；开发测试通过、待统一验收，不再列为未接入 | 区分可复现模式与正常模式；getrandom、urandom、AT_RANDOM语义一致；重复读取、EOF、flags及错误指针；保留确定性诊断配置 |
| D09 | 设备画像一致性 | 部分历史验收；第88轮已接入共享profile源与固定默认UID，uname/属性/CPU/Java消费者开发测试通过、待统一验收；第97轮Java http.agent按共享release/model/build生成、os.version复用uname，profile/JNI开发测试通过；历史机型/SoC/系统版本冲突及完整资源画像仍待统一 | 统一uname/Android属性/SDK/CPU/UID/PPID/Java环境；移除无意宿主泄漏和互相矛盾值；不把随意拼凑固定值当真实设备 |
| D10 | VFS边界和元数据 | 部分历史验收；第88–90轮已实现regular-file共享身份、rename/unlink/recreate、stat系列及maps inode一致，开发测试通过、待统一验收；第100轮目录namespace基本生命周期（mkdir/open/getdents/dirfd rename/unlink/stat inode）开发测试通过；第101轮read/getdents输出故障保持offset及close EBADF回归通过；第102轮补getdents d_ino/d_off（同fileObject身份、byte cursor）与零/过小缓冲错误回归通过；第103轮修dirent64长度对齐并解析尚未open的resolver子项inode；第104–106轮补write错误fd/权限与故障不改数据、writev/readv全向量表校验/1024上限/总长度溢出及部分完成返回，开发回归通过；无法解析的条目仍inode0，动态目录变更下byte cursor稳定性、目录权限/并发、链接、device与renameat2 flags仍待补 | stat/statx/fstat、dirfd、权限、重复mkdir、rename/unlink、fd/指针错误；逐项区分参考特殊行为与Linux语义 |
| D11 | prctl/资源查询 | 部分历史验收；第89–92轮已实现prlimit STACK/NOFILE/AS设置、hard提升权限校验及fd/mmap/mremap/brk/malloc/pthread栈限制接入，开发测试通过、待统一验收；完整限制语义/资源画像待补 | 按option处理SET/GET_NAME、SET_VMA等；非法option错误；sysinfo/affinity/prlimit与画像一致 |
| D12 | socket/pipe/poll | 局部模型有历史验收；第89–92轮已实现pollfd就绪、有限main/fiber poll调度、无peer recvfrom返回EAGAIN，开发测试通过、待统一验收；阻塞pipe read/readv与外层调度已落地；短iovec/零向量/权限故障不消费数据及第107轮总长度溢出预检开发测试通过；第108轮socket read/readv与recvfrom无peer EAGAIN一致性通过；无限等待、临时mask、EINTR、timeout写回及网络语义待补 | 明确本地服务模型，返回状态/超时/响应相互一致；避免修复后后台线程无限重试；补pipe空读和fd类型测试 |
| D13 | futex/线程生命周期 | 部分历史验收；第88–91轮已实现join/detach/pthread_exit、main退出与worker分离、线程型raw clone、非PI robust owner-death，开发测试通过、待统一验收；PI robust、无可运行线程时真正等待等仍待补 | 最大唤醒数、bitset、超时、main等待、join/detach、clear_child_tid、robust list及exit/exit_group区分 |
| D14 | CPU后端/计数器/异常 | 权限/高地址有三后端历史验收；第88轮已修Dynarmic exclusive比较/写失败/宿主修改与context失效，110项定向场景通过、待统一验收；**第111轮落地统一CPU工作量计数接口（emu.WorkCounter）：unicorn按UC_HOOK_BLOCK精确累计指令数、dynarmic用其自有cycle模型；hypervisor因guest在EL0原生执行、仅在陷入时返回宿主，无法观测指令，明确报告“不支持”并保持0，不以估算或宿主墙钟冒充（该差异由能力接口显式暴露，非静默填零）；计数钩子改为惰性安装，签名路径不再按块收税**；跨后端完整异常/exclusive仍待补 | CNTVCT与clock基准、权限、未映射访问、高地址、exclusive与异常；逐引擎记录支持程度，不以no-op宣称完成 |
| D15 | ART与静态检查动态覆盖 | 第88轮补ART真实入口与实现前提审查记录；仅静态核对，真实ART模块身份、ArtMethod/PrettyMethod ABI与间接分支及动态覆盖未完成；**第111轮完成取证与边界记录（未实现、未伪造模块、未猜符号）：确认 `0x3AFCE0`（PrettyMethod 扫描回调）位于腾讯自研 qvmp 虚拟化区，控制流为 3272 条指令的扁平化二分派发树（654 mov/movz、315 movk、364 cmp、87 b.eq、115 BR，区间 BR 密度 3.5% vs 全 .text 0.318%），其语义必须经 qvmp 去虚拟化才能还原，静态阅读无法得出符号匹配与返回 ABI；并以 VMProtect 检测方法论逐项打分确认**不是 VMProtect**（无 .vmp 节名、231 个导入且仅 1 个 dlsym、30845 条字符串、无 RWX 段），与自研 qvmp 相符。去虚拟化属独立大型工程，不在 D01–D16 范围** | 确认libart/PrettyMethod/Java栈、verifiedboot、模块扫描等分支可达性与结果字段，记录native地址与版本匹配 |
| D16 | 信号与其他缺失syscall | 信号mask有历史验收；第88–91轮已实现sigaction、pending队列/零超时等待、单层handler递送/rt_sigreturn及匿名单区间mremap，开发测试通过、待统一验收；第93–95轮altstack/SA_ONSTACK已落地且开发包测试通过；第98轮补关闭backend前释放所有暂停handler上下文；第99–101轮有限sigtimedwait main/fiber调度、非目标信号EINTR/active-wait入队及SA_RESETHAND开发测试通过；第105轮私有文件mremap已补（详见D04）；**第111轮四补：钉死 MAP_SHARED 与 mremap 的交叉边界并加测试（`mremap_shared_test.go`）——mremap 对 MAP_SHARED 区域返回 ENOSYS，不接受也不静默降级为私有副本，失败后共享映射与共享缓冲不受损。该边界重要在于：若按私有文件路径处理，mremap 会内容拷贝并悄悄断开共享，guest 以为仍在共享、实际写不回文件也不再被另一映射可见，即“假成功”。负控（让 mremap 接受 desc=mmap）下 shrink 返回了一个成功地址 1073741824，证实测试非空转**；可修改ucontext、嵌套handler、SA_RESTART/default动作、无限等待与其余mremap类型待补 | sigaction/procmask/altstack、kill/tgkill/sigtimedwait、mremap按目标需求推进；先写支持边界，再完成真实语义 |

## 已有修复，保留回归

- JNI/JavaVM unused slots置零：历史9.1.55 fe→ff已有实验；不等于JNI整体完成。
- auxv补齐：历史9.1.55 be→fe；不等于真正完整VDSO。
- 私有探针文件、目录枚举等已有路径修复：新VFS改动需回归。
- 原始Detection提取已存在：禁止通过修改提取值掩盖环境问题。

## 集中实现队列（第88轮起，未统一验收）

- D07：接口/数组类型元数据、DEX接口与对象数组检查已形成开发切片；已修正单字符普通类与primitive descriptor身份混用，dvm/emulator开发测试通过；内建类全量元数据、classloader、weak GC等仍未完成。
- D05/D10：稳定regular-file对象、rename/unlink、maps inode/deleted及显式guest-path loader identity开发切片已通过针对性测试；目录基本生命周期及I/O故障边界已补（第100–108轮）；目录动态cookie/权限/链接、loader未知路径及真实device号仍待补。
- D06/D13：join/detach、raw clone上下文、main退出及非PI robust owner-death已形成开发切片，定向测试通过，待集成；pthread attr已有bionic64 56字节ABI与用户栈/guard/owned映射回收开发实现；PI robust与无可运行线程时真正等待尚未完成。
- D08：统一per-emulator随机源及AT_RANDOM/syscall/device绑定已形成开发切片，空seed使用crypto、显式seed推进AES-CTR流，针对性测试通过；待集成审阅与统一验收。
- D14：Dynarmic exclusive比较、故障处理与上下文切换/宿主写入失效已形成开发切片，110个定向原生场景通过；仅该后端开发检查，未运行统一矩阵，跨后端计数/完整异常仍待实现。
- D16：sigaction与阻塞信号队列/零超时等待、单区间匿名private mremap已形成开发切片；第89轮补read/write/source-unmap/cleanup故障回滚测试通过，失败cleanup保留映射账本；第105轮私有文件mremap及其元数据/EOF/回滚测试通过。用户handler单层递送/rt_sigreturn已接入主调用与fiber安全边界，使用opaque CPUContext恢复；第91轮补撤销frame读权限错误处理。altstack/SA_ONSTACK、SA_RESETHAND、关闭时释放handler上下文及有限sigtimedwait/EINTR已落地并有开发测试；可修改ucontext、嵌套handler、SA_RESTART/default动作、无限sigtimedwait与其余mremap类型仍需实现。
- D11：第89–90轮实现per-Context资源限制与地址空间/fd分配执行，pthread栈allocator已接StackLimit/CanAllocateAddressSpace；第92轮prlimit与fd/mmap目标测试及kernel/emulator开发包测试通过，待统一验收。
- D12：pollfd ABI与regular/pipe readiness、finite main/fiber poll外层调度、无peer socket EAGAIN、阻塞pipe read/readv及socket read/readv一致性已形成开发切片；无限等待、临时sigmask、EINTR及timeout剩余写回、真实传输仍未完成。
- D09：共享profile源、固定默认UID及实际uname/属性/CPU/Java消费者已形成开发切片；第97轮http.agent与os.version已复用共享画像；机型/SoC/系统版本历史冲突仍待消除。
- D15：真实入口审查记录于[d15-art-implementation-notes.md](d15-art-implementation-notes.md)；JNI表尚无真实ART模块身份，ArtMethod/PrettyMethod ABI及间接分支未还原，动态覆盖仍未完成；不以无调用者辅助API代替动态覆盖。

以上为工作队列，不改变历史验收结论，也不将编译中间态或局部测试通过算作全部完成。D02 CPU统计、D04 shared/writeback/SIGBUS、D11完整限制语义及D12阻塞网络等仍未完成。

## 推进日志

- 第111轮补充七（第15轮：TestJNI 根因修复 + 工作区入库；结论：**TestJNI 已修，backlog 已纳入版本控制**）：
  - **TestJNI 根因（此前多轮记为"既有、与本轮无关、不声称修复"，本轮定位并修复）**：并非 JNI 实现缺陷，而是**探针自身的用法违反 JNI 契约**。用插桩版探针（把六个分量打进半字节）定位到 `same=0`，其余 ver=1/ul=5/al=3/pend=1/clr=1 全部正确。原因是 `native.c` 以 `got == s` 比较两个引用是否为同一对象。
  - **JNI 不保证同一对象的两个引用取值相等**，比较句柄不是合法的同一性判定，必须用 `IsSameObject`（槽 24）。本仓库的 `GetObjectArrayElement` 返回**新的** local ref 是**正确**行为（`TestJNIObjectArraysOwnObjects` 一直如此断言，并检查 `GetObjectRefType`==LocalRefType）。
  - **一次被证据推翻的尝试（记录以备后续）**：我曾先改实现，让 `GetObjectArrayElement` 复用已有 local 句柄以使 `got == s` 成立。该改动使 `TestJNI` 通过，但**打破了 `TestJNIObjectArraysOwnObjects`**（`Get must return fresh local`）。经查 Android 官方 JNI 指引（同一对象可有不同引用值，需用 `IsSameObject`）确认既有测试正确、我的改动错误，遂**完整回退**（`dvm` 与 handler 均还原，未留下未使用代码）。最终修法只改探针一行：`got == s` → `IsSameObject(got, s)`，`native.so` 用原工具链（zig cc, aarch64-linux-musl）重建，**未改动任何 VM 行为**。
  - **TestJNI 现为非空转**：负控（令 `IsSameObject` 恒假）使测试以原签名 `jni_probe = 11, want 12` 失败，还原后通过。
  - **工作区入库**：295 项未提交变更中，本地 IDA 数据库（`*.id0/id1/id2/nam/til`，合计约 56MB）与反编译导出目录 `*_export_for_ai/`（约 96MB）加入 `.gitignore`——全仓此前**从无**任何 `_export_for_ai` 或 IDA 库文件被跟踪，与既有惯例一致；`third_party/src/dynarmic` 的 dirty 状态为本地构建产物，保持不动。已提交 293 个文件，**`docs/qsign-detection-compatibility-backlog.md` 至此纳入版本控制**（此前为未跟踪，第14轮曾被误写清零、仅靠会话记录恢复，该风险已消除）。
  - 回归：`gonidbg` 全量（emulator 由"仅 TestJNI 失败"变为**全绿**）、`internal/...`+`dvm` 三 tag 组合、`go vet`、`qrapi-compat` 均通过；`qsign/internal/session` 的 `TestManagerSessionSignMatchesBaselineShape` 仍因 unicorn 单次签名约 120s 超过 60s 会话超时而失败——**既有缺口，pristine HEAD 同样失败，与本轮 JNI 改动无关**。

- 第111轮补充六（第14轮：负控决定性验证 + 六项 sign 复验；结论：**"禁止假成功"由测试强制，六项 sign 无回归**）：
  - **对 objective 的"禁止周期 copy / 假成功"做决定性负控。** 此前的共享映射测试是正向验证，本轮补上反向验证：把 unicorn 的 `MemMapAlias` 临时改为"不动用调用方缓冲、直接映射一块私有区域"——正是 objective 禁止的**假成功**实现。结果三个别名测试立即失败，且失败信息直指要害：
    - `TestSharedAliasVisibilityNative`：`B observed "\x00..." want "SHARED-VIA-ALIAS" (mappings are not shared)`
    - `TestSharedAliasOffsetNative`：`offset mapping observed "\x00..." want "SECOND-PAGE"`
    - `TestSharedAliasSurvivesAllocatorReuseNative`：`shared page was freed while still mapped`
    证明这些测试**确实能捕获"表面成功、实际未共享"**，不是空转。负控已还原并复核（`NEGATIVE CONTROL` 计数为 0）。
  - **确认共享是"同一物理页"而非拷贝。** 全仓 `file_mapping_shared.go` 仅 1 处 `copy(`，位于 `newSharedObject` 的一次性文件→backing 初始化；共享路径本身无任何周期拷贝。因该文件为 4 页粒度，`TestSharedAliasOffsetNative` 另行证明按偏移映射时写入落在偏移处而非缓冲起点。
  - **六项 sign 复验（本轮重跑，非沿用旧结果）**：全部 exit 0。9.1.16 六项不变量齐备——`sign` 长 152、`token` 长 24、`maskVal == extractedHex == 01180000000000ff000502000000`；9.3.70 `sign` 长 512、`token` 长 24、**无 Detection 对象**。字节数 6827–6828 / 2031。
  - **逐字段比对确认 9.1.16 的 ±1~2 字节浮动非回归**（40 个字段中 13 个不同）：差异全部落在 `sign`/`token`/`packets`/`checkVal`/`xorVal`/`memcpyKey`/`memcpyIndex`/`feBoundTransformInput` 等**每轮可变材料**；而三个不变量字段 `maskVal`、`extractedHex`、`detectionSummary.maskVal` **完全一致**。即签名语义稳定，仅材料轮换。
  - 回归：`gonidbg/internal/...`+`dvm` 三 tag 组合、emulator T1/T2 定向、`go vet`、`qrapi-compat` 全绿；唯一失败仍为既有 `TestJNI`。产品默认超时保持 60s 未改（验签用临时长超时二进制，已还原）。

- 第111轮补充五（D15 取证补强与方法论复核；结论：**边界结论经独立复核成立，并更正一处表述**）：
  - **把 qvmp 判定从"印象排除"升级为可复算的取证。** 此前 d15 文档缺失最关键的一条边界——回调 `0x3AFCE0` 为何无法静态还原。本轮补入 `d15-art-implementation-notes.md`，并逐项独立复核：
    - `.dynsym` 中确有四个 qvmp 解释器符号（`_arm64_qvmp_interpreter_default`@`0x3a93ac`、`_int32`@`0x3a96d0`、`_double`@`0x3a9790`、`_float`@`0x3a9850`）。该二进制已 strip，故 `nm` 无输出，须用 `nm -D`/dynsym 读取——这一点本身也曾误导过我一次。
    - `[0x3afce0,0x3b3000)` 经 4 字节定长解码**恰好 3272 条指令**，其中 mov/movz 654、movk 315、cmp 364、b.eq 族 87、BR 115。
    - **间接派发密度是判定性证据**：该区 BR 密度 3.5%（115/3272），而全 `.text` 为 0.318%（3194/1005368），相差约 11 倍——扁平化 handler 派发树被限定在该区，非全局现象。
  - **按 VMProtect 检测方法论逐项打分，确认不是 VMProtect**：判定性的 `.vmp0/.vmp1/.VMP` 节名**不存在**；导入 231 个（VMP 预期 <10 且靠 `dlsym` 批量解析，实测仅 1 个 `dlsym`）；字符串 30,845 条（VMP 表现为字符串贫乏）；无 RWX 段，`.text` 为 `r-x`。仅"局部密集间接派发"一项命中，正落在方法论的"可能是其它虚拟化器"分支，与自研 qvmp 相符。
  - **更正一处既有表述错误（自我纠错）**：此前记为"`crc32_*` 与 `inflate*` **导入**"不准确——它们**静态链接进本二进制**（`nm -D --defined-only` 可见 `crc32`@`0x3b7568`、`inflate`@`0x3b7e64` 等为已定义导出）。"压缩+校验+虚拟化"的组合判断不变，但用词已更正，`round111-implementation-survey.md` 同步修正。
  - **边界结论不变且更明确**：`PrettyMethod` 扫描**意图**有确证（搜索字符串可独立复算），但回调语义必须经 qvmp 去虚拟化才能还原；故"禁止据 `PrettyMethod` 子串猜符号并绑定总成功函数"继续有效。去虚拟化需 handler 表提取、字节码抽取、语义映射与逐版本地址核对，属独立大型工程，**本轮不实现、不伪造模块、不猜符号**。
  - 回归：`gonidbg/internal/...`+`dvm` 三 tag 组合通过；emulator/kernel 的 T1/T2/D16 定向（CPU 时钟、共享映射、mremap×MAP_SHARED 边界）通过；`go vet` 干净；`qrapi-compat` 通过；唯一失败仍为既有 `TestJNI`。

- 第111轮补充（三后端端到端回归）：补齐上一轮缺失的一环——kernel 的 CPU 计数测试此前只用桩计数器（`fakeWorkCounter`），只证明算术、不证明有真实引擎喂数据。新增 `gonidbg/emulator/cpu_time_e2e_test.go`，用真实 guest 程序（`mov x0,#500`/`subs`/`b.ne` 循环）经真实引擎执行后读取 CPU 账目：**unicorn 1003 instructions、dynarmic 1004 cycles**，均为真实测量值；hypervisor 无 WorkCounter，测试**通过**（而非跳过）地断言其进程/线程 CPU 时间必须为 0，一旦将来有后端开始编造数字即在此失败。为此新增 `Context.GuestCPU(tid)` 导出访问器。hypervisor 三后端回归补齐：`-tags hypervisor` 签署后 `internal/emu`、`internal/kernel`、`emulator` 三个测试二进制全部 PASS，WorkCounter 相关测试按能力诚实跳过。

- 第111轮补充二（线程归属缺陷修复与既有超时缺口定性）：
  - **修复真实缺陷：guest CPU 时间按查询者计费。** 此前 `guestCPUMeasurements` 以传入的 `tid` 调用 `SyncGuestWork(tid, tid)`，把累积未结算工作量记到**查询者**头上，归属由“谁先读时钟”决定，会覆盖调度器在切换点已确立的归属。改为在 `cpuAccount` 记录 `running` 线程、新增 `ChargePendingWork()` 以 running 结算，并在启动时登记主线程（此前只有 fiber 切换会登记，主线程工作被记到 tid 0，实测 `thread=0 process=1003`）。
  - **该缺陷由负控发现而非猜测。** 新增 `cpu_time_attribution_test.go`：第一版直接调 `noteThreadSwitch`，关闭调度器钩子后**仍通过**（测试空转）；第二版改为驱动真实 `runFiberSlice`，负控**仍通过**，由此追出上述归属缺陷。修复后负控如期失败（`worker CPU = 0, want 250`）。
  - unicorn 的 `UC_HOOK_BLOCK` 计数钩子改为**惰性安装**（`ucs_enable_instrs`，首次读取时挂载、幂等），此前无条件安装会对从不读取该计数的签名路径按块收税；改动后计数仍精确。
  - **定性既有缺口（未修复、不声称修复）：unicorn 签名耗时与 60s 会话超时不匹配。** 本机实测 unicorn 单次 sign 需 70–144s，超过 `sessionWarmupTimeout`/`sessionTaskTimeout`（均 60s），故 `TestManagerSessionSignMatchesBaselineShape` 与 unicorn smoke 常以 `context deadline exceeded` 失败、输出 0 字节。用 `git worktree` 建 pristine HEAD 对照：**HEAD 同样失败**（91.9s、97.6s，均 deadline、0 字节），故属既有缺口。把两个超时临时调到 600s 后六项 sign 全部产出有效 JSON 且不变量成立，证明失败原因是超时而非签名语义；**超时值已还原为 60s，未擅自改动产品默认**。
  - 自我纠错：最初“关闭块钩子后 82s 通过”的测量被后续复测推翻（同一改动下 119–139s 仍失败），是负载波动造成的假象，未据此下结论。
  - hypervisor 引擎重新构建后需重新 codesign，否则 `hv_vm_create` 返回 0xfae94007(HV_DENIED)，表现为“签名失败”实为权限缺失。

- 第111轮补充三（guest 级 SVC 计时取证与启动登记缺陷修复）：objective 要求驱动 `clock_gettime(CLOCK_PROCESS/THREAD_CPUTIME_ID)`、`times()`、`getrusage()`，但此前只在 Go 层验证、既有 native 探针只覆盖 `clock_gettime` 错误路径。新增 `cpu_clock_syscall_native_test.go`，用真实 `svc #0` 手法在真实 guest 循环执行后读取三处输出：unicorn `1.005µs`/`1.008µs`、dynarmic `1.004µs`/`1.008µs`，均非零且来自真实执行测量；负控（去掉主线程登记）如期失败。**同时修正真实缺陷：启动登记用了未解析的 `cfg.Pid`**（未设置时为 0，即 guest 无法命名的虚构线程），导致真实线程 `CLOCK_THREAD_CPUTIME_ID` 读回 0；改为 `currentThreadID()`。另修正两处**我自己写错的测试断言**：跨两次 `clock_gettime` 断言 `thread<=process` 不是不变量（每次调用本身执行更多 guest 代码）；空转断言用前后两次 syscall 对比会被调用自身的工作污染，改为直接读账目。

- 第111轮补充四（D16 与 MAP_SHARED 的交叉边界）：新增 `gonidbg/internal/kernel/mremap_shared_test.go`，钉死 `mremap` 对 MAP_SHARED 区域返回 ENOSYS（三种形态：shrink / MAYMOVE grow / same size），且拒绝后共享映射与共享缓冲不受损。该边界要紧在于：若把共享区域按私有文件路径处理，`mremap` 会内容拷贝并悄悄断开共享，guest 以为仍在共享、实际写不回文件也不再被另一映射可见——即“假成功”。负控（让 mremap 接受 `desc=mmap`）证实测试非空转：负控下 shrink 返回了成功地址 `1073741824`，正是该隐患。**共享区域的真实 mremap 仍未实现，如实记为缺口。**

- 第111轮（T1 CPU/资源计数 + T2 真实共享映射 + D15 边界取证；结论：**两项收尾工作均已实现并在三后端回归，六项 sign 无回归**）：
  - **T2 真实共享映射（D04/D16）**：MAP_SHARED/MAP_SHARED_VALIDATE 经真实 backing/alias 让多映射共享同一物理页，unmap 与 msync(227) 真实写回文件。三后端各自真实实现：unicorn `uc_mem_map_ptr`（unicorn 无宿主指针取值接口，故共享字节须由调用方提供）、dynarmic `ptbl`+共享页引用计数、hypervisor 按 IPA 共享宿主页。匿名 shared 与非法 sharing 位仍拒绝。**非空转验证：把共享分支短路为私有拷贝后 4 个共享测试立即失败。** 过程中修掉一个真实缺陷：`hv_vm_destroy()` 未清理进程级 `g_pages`，新 VM 复用同地址会解析到已死宿主页。
  - **T1 CPU/资源计数（D02/D11）**：guest 工作量→虚拟 CPU 时间，绝不用宿主墙钟。unicorn 用 `UC_HOOK_BLOCK` 精确指令数（1001 指令循环实测 1002，多出的是越过循环后的执行）；dynarmic 用其自有 cycle 模型（同程序 2022 cycles，单位如实标为 cycles）；hypervisor 在 EL0 原生执行无法观测指令，报告不支持并保持零模型（能力边界，不是缺口）。驱动 `clock_gettime(CLOCK_PROCESS/THREAD_CPUTIME_ID)`、`times()`、`getrusage()` ru_utime，1 GHz 虚拟核。**关键测试：guest 空转 20ms 真实宿主时间不得改变 CPU 时间，实测不变。**
  - **修掉一个引擎缺陷**：unicorn `uc_mem_protect` 不失效已翻译块，导致撤销执行权限后热块仍可执行。最小复现：预热→`MemProtect(ProtRead)`→仍执行；仅显式 `FlushCache()` 才得 `UC_ERR_FETCH_PROT`。修法是在 shim 的 `OP_PROTECT`/`OP_UNMAP` 内合并 TB flush，使调用方无法遗漏；负控证实（去掉两处 flush → `TestProtectRevokesExecuteOnWarmBlockNative` 失败；恢复 → 通过）。dynarmic 本已 `ClearCache()`，hypervisor 用硬件 stage-1 权限。
  - **D15 仅取证与边界记录**：静态核实 ART 动态覆盖前置依赖腾讯自研 qvmp 去虚拟化（`_arm64_qvmp_interpreter_default/_int32/_double/_float`，各 0xc0 字节；3272 条 `mov/movk/cmp.b.eq` 扁平化二分派发 + `BR X8`），属独立大型工程。不实现、不伪造模块、不猜符号。
  - **六项 sign 复验**：全部通过（exit 0），9.1.16 长度 76/176/12 且 `extractedHex == maskVal == bitVal == 01180000000000ff000502000000`、`checkValByteLength=64`、`detectionSource=memcpy`；9.3.70 长度 256/177/12、无 Detection 对象。9.3.70 与第110轮基线逐字节一致（2031）；9.1.16 JSON 6823–6825 与基线 6828 的差异经逐字段比对**全部为每轮可变material**（sign/token/packets/memcpyKey/memcpyIndex），非语义回归。
  - 记录两条非语义基线差异，避免后续误判：(a) JSON 字节数随可变十六进制材料浮动；(b) `memcpyKey`/`memcpyIndex` 每轮不同（本轮 unicorn 6/6、dynarmic 10/13、hypervisor 1/18），故 mask 在 `checkVal` 中的**偏移不是不变量**，真正的不变量是 `extractedHex == maskVal == bitVal`。
  - 已知既有缺口（未修复、不声称修复）：`TestJNI`（`jni_probe = 11`，期望 12）在本轮改动前即失败，且不触及本轮任何系统调用；根因在此前未提交的 JNI 改动。hypervisor 的 guest CPU 时间保持 0，为引擎能力边界。D15 动态覆盖未实现。

- 第108轮：发现socket read/readv仍经chardev返回0，和recvfrom无peer EAGAIN冲突。sysRead增加socket无数据EAGAIN，readv统一走sysRead保留随机设备入口；三读取路径与pipe/readv定向通过。MAP_SHARED只读调查确认需新增真实backing/alias API与后端ownership，尚未放行MAP_SHARED，不能用复制替代alias。D12总表同步，未启动统一验收。

- 第107轮：pipe readv加入全部iov总长度SSIZE_MAX溢出预检，防止非法请求先消费pipe数据；kernel/emulator的TestPipe|TestReadv定向通过。启动MAP_SHARED跨后端alias/backing API调查，要求真实共享可见性，不接受周期copy或返回假成功。D12总表同步，shared实现尚未完成，未启动统一验收。

- 第106轮：非pipe readv不再只读前64个向量；先校验1024上限、完整iov映射/后端读取长度与总请求signed溢出，再按读取结果返回部分完成字节。新增输出权限错误不消费offset与正常双向量回归，kernel开发包通过；pipe独立路径保持原语义，完整I/O访问模式等仍待审查。D10总表同步，未启动统一native/sign。

- 第105轮：私有文件mremap已落地并通过`TestMremap|TestFileMapping|TestFileDontneed`及kernel全包，保留offset/inode、脏私有页、EOF零填充和失败cleanup元数据；fixed/DONTUNMAP/old_size0边界明确ENOSYS。父同时收紧writev：fd/dir/计数/iovec映射与溢出校验统一走sysWrite，部分失败只返回已写字节；大向量、无效fd、过量iov定向回归通过。D04队列同步，未运行最终native/sign。

- 第104轮：启动私有文件mremap元数据/增长回填/失败回滚，以及资源统计真实计数接入审查（不把虚拟页数假作RSS或墙钟假作CPU）。父修sysWrite未知/只读fd错误、guest读权限与后端短读/失败EFAULT，保证故障不修改文件与offset；旧测试补合法映射缓冲区，kernel开发包通过。D04队列同步为实现中，未启动统一native/sign。

- 第103轮：纠正第102轮d_ino范围表述：仅已注册对象非零。现对可解析resolver子项首次枚举时取得同一身份，未解析/拒绝子项仍保留inode0，不能宣称完整。修linux_dirent64按19字节头+name+NUL后8字节对齐（旧24+name造成部分长度偏大）；新增不同长度和未open子项一致性测试，定向及kernel包通过。byte cursor在目录内容变更时的稳定性仍待完善；总表同步，未启动native/sign。

- 第102轮：目录getdents输出现在在编码后写入同一fileObject namespace的d_ino，并使用下一条记录字节偏移作为d_off；零缓冲返回EINVAL，错误输出不推进cursor。新增rename后目录/子项inode和cookie回归，`TestGetdents|TestDirectory`通过。信号默认动作/EINTR注册继续收尾，未启动统一native/sign。

- 第101轮：恢复SignalWait签名一致性；旧regular-read测试补真实映射缓冲区后kernel/emulator通过。父补getdents输出权限/后端错误返回EFAULT且不推进cursor，目录测试同步合法输出映射；TestGetdents/Directory/RegularRead通过。信号子任务交付非目标EINTR（保留pending）与活跃有限等待入队注册，kernel/emulator开发包通过；默认信号动作和无限等待仍缺。总表D10/D16同步，最终native/sign未开始。

- 第100轮：目录namespace子任务交付，mkdir重复/父校验、open/getdents、目录rename递归迁移及dirfd身份、非空删除拒绝与stat系列inode一致，子任务kernel/vfs开发包通过；getdents完整ABI仍待补。父修regular read输出权限/MemWrite失败不前移offset、巨大count不误判EOF、目录EISDIR及close EBADF，新增回归暂被并行SignalWait测试签名中间态阻止编译，待下一轮集成；D10总表同步。信号等待EINTR/active-wait入队语义继续实现，未启动最终验收。

- 第99轮：有限sigtimedwait子任务完成，覆盖main/fiber生产者、超时EAGAIN、TID/mask捕获及禁止nested Start，报告gonidbg默认全包通过；NULL无限等待、非目标EINTR及未屏蔽无handler信号接收仍未实现。父补SA_RESETHAND：成功递送才清除handler，失败不重置、sigreturn不恢复一次性handler；TestSignal两包通过。D16总表同步，目录子任务继续；未启动native/sign验收。

- 第98轮：SignalWait hook编译恢复，kernel/emulator及qsign runtime/profile开发包通过，关闭第97轮runtime待测项。父审查Close发现仅释放fiber context，未释放暂停handler持有的独立context，新增ReleaseSignalFrames并在backend关闭前调用；测试多TID清理、mask恢复及重复调用不double-free，TestSignal两包通过。目录与非零sigtimedwait仍在实现验证中，D16总表同步，未启动最终native/sign。

- 第97轮：恢复目录生命周期与非零sigtimedwait两条完整功能实现线。父消除Java http.agent硬编码Android12/114514与共享release/model/build冲突，并将Java os.version与uname接为同源；profile/JNI针对性测试通过，runtime测试暂被并行SignalWait字段中间态阻止编译，未宣称该包通过。保留SDK26与TKQ1/机型/SoC历史矛盾，未捏造真实设备一致性。总表D09已同步，统一native/sign仍未开始。

- 第96轮：确认中断的内建类元数据已在ResolveClass新建路径接入；父补Number/Integer、String/CharSequence、Throwable/Error、ArrayList/Iterable及数组协变正反例和显式super/nil不覆盖测试，TestJNIBuiltin通过。核查scheduler_pipe测试已覆盖main/fiber read/readv及防nested Start、无生产者显式错误，现有JNI/Pthread/Signal/Pipe定向开发测试通过；不把目录尚未落地的语义算作完成。D07总表同步，最终验收未启动。

- 第94–95轮：四个子任务中途失败，父按磁盘状态接管，修复brk溢出测试uint64类型和pipe/file_identity未使用导入；kernel/emulator/dvm开发包恢复通过。brk拒绝pageUp溢出，避免将极大增长解释成缩小并unmap已有堆。补pipe短iovec读取、零向量及撤销写权限不消耗数据的回归，与brk定向测试通过。目录变更和内建类元数据仍须核对实际完成范围，pipe与altstack保留审阅中，未启动native/sign统一验收。

- 第93轮：集中实现前两模块默认Go全包检查通过（不含native/sign验收）；继续并行阻塞pipe读调度与altstack。父修fd分配int32循环溢出终止条件，新增AS降低后等量/缩小替换、未映射区域不抵扣、部分重叠、溢出与只检查不修改账本的边界测试，连同TestPrlimit定向通过。总表D12/D16同步标记进行中，尚未统一验收。

- 第92轮后总表纠正：此前只同步集中实现队列/日志，遗漏优先队列当前状态。本次直接更新D04–D16总表，并修正maps发布说明与D11旧描述；D01–D03无新增实现，保留原状态。新增实现统一标为开发测试通过/待统一验收，未把未实现缺口或历史模型验收改为全部完成。

- 第92轮集中集成：poll开发切片已通过针对性kernel/emulator测试；主线程短deadline与worker长poll取最早deadline，fiber等待不在backend内递归Start；无限无就绪明确ENOSYS。资源限制测试暴露旧prlimit期望与UID/无限hard边界，已修正并保持默认非特权UID；父新增通过真实prlimit Dispatch降低AS后malloc失败、释放容量后成功的集成回归。kernel/emulator开发包测试通过；未启动完整native/sign。

- 第91轮集中集成：kernel/emulator开发包测试通过；检查新signal return发现后端host读可绕过guest权限，补完整frame可读预检及撤销权限后不恢复/不释放context、恢复权限后可重试的回归，`TestSignal`通过。pthread属性与有界signal delivery开发切片已更新队列；资源agent继续prlimit setter与全部分配入口，poll agent继续外层调度及main/worker deadline一致性。未启动完整native/sign验收。

- 第90轮集中实现：loader显式guest path身份桥接已通过生成双PT_LOAD ELF的LoadModule测试，覆盖stat/maps inode、rename/unlink/close/recreate与缺失/拒绝路径；不从host path推断，不把loader放入madvise文件回填账本。父修复Alloc绕过AS限制及忽略MemMap失败，WriteScratch失败不会空地址写入并回滚映射；新增零长度/溢出/map/write/cleanup故障测试，定向通过。pthread属性与资源执行、poll等待和信号递送仍在并行集成，未运行最终native/sign。

- 第89轮集中实现：补mremap复制读取/写入/源解除映射/目标回滚失败四种故障测试，确认源内容和权限保持、后端cleanup失败时保留账本；`go test -C gonidbg ./internal/kernel -run TestMremap -count=1`通过。并行开始loader身份桥接、pthread属性/用户栈、资源限制真实执行、poll就绪与信号递送；仍属开发阶段，未跑最终native/sign。相关切片尚在实现，未将任何未完成语义改为已验收。

- 第88轮集中实现：并行落地JNI接口/数组元数据与显式primitive身份、regular-file inode/rename/unlink、pthread生命周期/raw clone/non-PI robust、统一随机源、共享profile源、信号动作/队列以及Dynarmic exclusive修复。父集成开发检查 `go test -C gonidbg ./dvm ./internal/kernel ./emulator` 与 `go test -C qsign ./internal/profile ./internal/runtime ./internal/jni` 通过；过程中修复旧primitive测试、nil测试上下文、random API测试与mremap旧注册断言。未运行完整native/sign矩阵，未进行最终验收。mremap实现仍在补边界；其余真实缺口见集中实现队列及独立说明，保留持续任务。

- 第87轮D07：GetSuperclass现在优先返回已登记的直接Super，不再把所有非Object类都跳到Object；缺失元数据保留原Object fallback，Object返回NULL。三后端JNI函数表测试覆盖Child→Base→Object→NULL、与IsAssignableFrom方向一致、删除返回local后重新查询保持类身份。两模块全套、三后端TestNative+PHDR以及Dynarmic/hy两版本四项sign通过，旧mask不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round87.json`。总表D07同步；只读审查确认Class无interface/primitive kind，ResolveClass缓存后不补Super，NewObjectArray丢失elem类型，均列为后续缺口，不宣称完整Java类型模型。

- 第86轮D07：修复JNI slots11/32无条件true，按source→target同一Class/显式Super链判断，无关类false，引用类型到Object及NULL对象IsInstanceOf为true；循环Super防死循环。默认测试验证继承方向/无关类/循环链，三后端真实JNI函数表验证String/Object/Integer、反向关系及NULL。两模块全套、三后端TestNative+PHDR、Dynarmic/hy双版签名四项通过，旧mask不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round86.json`。总表D07同步；接口及数组协变、缺失Super元数据尚未补齐，GetSuperclass旧逻辑另待处理，不宣称完整Java类型系统。

- 第85轮D04/D05：审查发现mmap仅实现private，但原flags&MAP_PRIVATE检查误接受其他MAP_TYPE（如3），不能为maps显示s而伪造shared支持。改为低4位必须为MAP_PRIVATE；其余不支持类型在任何固定替换前拒绝。默认tests覆盖0/1/3/6/a/e × file/anonymous，原映射内容/权限/路径偏移不变；三后端真实SVC固定替换拒绝及ProcMaps不变通过。两模块全套、三后端TestNative+PHDR及默认实时maps下Dynarmic/hy两版四项sign通过，旧mask不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round85.json`。总表D04同步；当前p对应private-only能力边界，不声称完成shared、共享写回或inode/deleted身份。

- 第84轮D05默认策略收敛：qsign默认maps resolver放行至实时guest映射，仅QSIGN_LIVE_MAPS=0保留旧fixture；新增空值/1/非0分流回归，保留显式0嵌入fixture测试，文档写明启动期配置及输出差异。两模块全套通过，模拟器未改，复跑第83轮三后端原生测试产物通过；重建本轮签名程序，在环境中删除QSIGN_LIVE_MAPS后Unicorn/Dynarmic/Hypervisor×9.1.16/9.3.70六项全部通过，旧mask均01180000000000ff000502000000，两版字段长度76/176/12、256/177/12。JSON `/tmp/qsign-{unicorn,dynarmic,hypervisor}-{9.1.16,9.3.70}-round84.json`。总表D05及检测面审计F01同步；inode/device/deleted及maps shared标志仍不完整，不声称动态检测全部覆盖。

- 第83轮D05/D13：PHDR快照登记fiber所有权，finishFiber仅回收该fiber残留，正常release同步清除owner记录；unmap失败保留映射及owner以便显式重试，不影响main/其他挂起fiber或parked状态。默认测试覆盖yield后正常返回/SYS_exit/fault、owner隔离和失败重试；三后端原生PHDR探针验证callback执行故障及SYS_exit绕过bridge release后无泄漏。首轮原生断言误要求worker故障返回error，但scheduler既有契约是置done并隔离故障，改正断言后全部通过，未改变该运行时契约。默认gonidbg全套及两模块基线、三后端TestNative+PHDR、Dynarmic/hy两版四项sign通过，旧mask不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round83.json`。D05总表同步；存活调用longjmp、fixture与inode/deleted身份仍待补。

- 第82轮D05：顶层main CallFunc登记自身PHDR快照，error返回时仅释放本次main残留；嵌套调用不提前清理、已有/挂起fiber快照保留，backend unmap失败保留账本与原error。新增default ownership/失败回滚测试；PHDR真实回调测试补hy，三后端均验证遍历、提前返回、嵌套寄存器/外层info存活及不可执行callback异常后的回收。两模块全套、TestNative加TestPHDRBridgeNativeCallbacks、Dynarmic/hy双版本四项签名全部通过；旧mask不变，JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round82.json`。总表D05同步标注partial验收；fiber异常退出、成功longjmp绕过release及backend清理失败自动重试未实现，fixture/inode/deleted仍有缺口。

- 第81轮D02测试/审查：新增跨clock CPU IDs 2/3、getrusage SELF/THREAD/CHILDREN及times tms字段的共同零计数契约测试；切换两个TID、Epoch=0/指定值、host elapsed起点1秒/24小时，CPU输出均保持零且不越界。两模块全套通过；运行时代码未改，本轮不重复native/sign，沿用第80轮三后端TestNative及Dynarmic/hy双版本四项签名证据，不能称为第81轮新测。并行审查确认各backend缺少统一retired-instruction/cycle计数，host运行耗时不可冒充guest CPU；尚未实现计数source或真实CPU计量。同步总表D02，纠正检测面审计T01–T03沿用旧实现的陈旧描述。后续真实计数需先定义并接入跨引擎guest work来源，children进程统计不能混同worker线程退出。

- 第80轮D07：ReleaseByteArrayElements在COMMIT/普通回写前验证完整guest buffer可读，跨页权限撤销或映射洞失败不读取backend、不部分修改数组且保留pin；ABORT仍无需读取即可释放。新增跨页/洞模拟后端单测和三后端真实JNI表PROT_NONE回写拒绝探针。两模块全量、三后端全部TestNative、Dynarmic/hy两版本四项签名通过；旧mask不变，JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round80.json`。总表D07同步更新，不宣称其他JNI API和失败组合全部完成。并行D02计数方案审查不构成运行时实现或验收。

- 第79轮D10/D11集成验收及总表校正：getcwd验证含NUL的实际2byte输出权限和backend错误，无效输出返回EFAULT；prlimit仅支持STACK/NOFILE/AS静态查询，校验32bit PID/resource、已知guest线程及16byte读写范围，非法资源EINVAL、未知目标ESRCH；有效设置及未建模资源明确ENOSYS，不伪造成功。两模块默认全套、三后端全部TestNative（新增真实SVC资源/目录只读失败探针）及Dynarmic/hy两版本四项签名均通过，旧mask不变，9.3.70签名长度256/177/12；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round79.json`。修正长期只追加日志不更新优先队列的维护问题：总表逐项区分已验子项与剩余缺口，清除“第70轮已启动”旧占位。整体目标未完成。

- 第78轮D11/D13：新增Context.ThreadExists回调并接入scheduler，affinity目标按signed32 pid_t解码；非零目标经完整guest线程存活查询，main和非done兄弟接受，未知/负值/done返回ESRCH，不查宿主任务。新增scheduler各状态单测及三后端真实SVC存活→done目标回归。两模块全套、三后端全部TestNative、Dynarmic/hy两版四项签名通过，mask基线不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round78.json`。affinity仍为固定八CPU掩码，不支持设置亲和性或跨guest进程查询；完整CPU/资源统计及main独立退出模型仍待完成。

- 第77轮D07权限补验：GetStringUTFChars/GetByteArrayElements在分配前检查非NULL isCopy单字节输出可写，避免host MemWrite绕过guest只读保护；新增三后端字符串只读isCopy失败且无pin分配的原生断言。原byte-elements mock夹具补登记其既有isCopy映射，失败回滚断言保留基线映射。两模块全套、三后端全部TestNative与Dynarmic/hy两版四项sign通过，mask基线不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round77.json`。并行审查确认affinity忽略目标PID，暂不采纳只接受self/current而误拒兄弟线程的局部方案；后续需scheduler存活TID查询接口。真实CPU统计和完整画像仍未完成。

- 第75–76轮恢复并集成D07/D11：两子任务中止留下undefined stringUTFPin与sysinfo失败测试，父接管后补齐。sysinfo改为ARM64 112字节结构，完整输出可写检查和backend EFAULT，固定模拟4GiB/2GiB/1000s/64进程未变；sched_getaffinity固定八CPU mask，拒绝小于8或非8倍数size，输出8byte可写检查与失败返回；JNI UTF chars以global pin保活对象，ModifiedUTF8不变，匹配活别名释放mapping和pin，原local删除后仍可释放。两模块全套、三后端全部TestNative通过（新增UTF字符串释放及affinity边界真实指令探针），Dynarmic/hy两版四项签名通过，旧mask基线不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round76.json`。尚未覆盖完整sysinfo实时资源统计、affinity目标PID语义、其他字符串API以及全部失败回滚路径。

- 第74轮并行D01/D07：setsockopt208移除无条件成功，fd用独立socketState识别，非法fd/非socket分别EBADF/ENOTSOCK；支持SOL_SOCKET REUSEADDR/KEEPALIVE布尔状态，其余ENOPROTOOPT，长度/指针校验；不建模真实网络。JNI byte elements使用独立global pin，COMMIT保留并回写、ABORT不回写且释放，别名对象匹配，失败短读不部分回写，最终解除映射；weak global新增独立类型及New/Delete/提升local，当前无GC所以不模拟自动清除。两模块默认全套与三后端全部TestNative通过（新增真实JNI表COMMIT/ABORT及weak引用探针）；Dynarmic/hy两版四项签名通过，9.1.16 mask基线不变，JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round74.json`。仍需真实weak GC、完整网络与arrays其他类型生命周期。

- 第73轮四项并行集成：D09 Config UID同步内置/proc/self/status，与syscall/auxv交叉测试通过；D05/D10路径newfstatat/statx优先使用成功读取后的writable overlay，和fstat/mmap大小一致，保留resolver显式错误；D14新增clock_getres(114)，coarse时钟1ms分辨率及gettime量化，其他1ns仅为模拟timespec表示精度，CPU计数仍零、Epoch契约未改；D13 worker set_tid_address登记地址，退出完整4byte可写且写成功后清零并wake1，零指针注销，无效地址不唤醒。默认两模块全套、三后端全部TestNative通过（新增stat写后大小及clearChildTID真实SVC探针）。重建三tags后Dynarmic/hy两版四项签名通过，9.1.16 mask基线不变，JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round73.json`。本轮不包含clone标志登记clear_child_tid、主线程生命周期、画像全链、inode/deleted或CPU计数器统一；两个子任务异常结束后的代码由父接管补齐再统一验收。

- 第72轮并行D07/D13/D16：实现JNI Push/PopLocalFrame与EnsureLocalCapacity，Pop清理子frame并在父frame建立结果local，global/对象身份保持；frame状态按fiber切换，worker结束后清理local且恢复主线程引用状态。worker SYS_exit仅终止当前fiber，exit_group仍终止进程；main exit仍保留当前单主线程运行模型限制。新增三后端原生探针经真实JNI表/guest SVC验证frame生命周期、信号mask继承及父子独立、worker退出后主执行继续，全部通过；两模块默认全套通过。三tags重建后Dynarmic/hy两版四项sign全部通过，旧版mask基线不变；JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round72.json`。仍未实现完整join/detach/clear_child_tid、main exit后工作线程继续、信号递送与weak global GC。

- 第71轮D13/D16：kernel新增线程状态继承/清理API，scheduler创建fiber（含pthread/clone路径）时快照父线程信号掩码及prctl名称；正常返回或执行故障终止时释放对应TID状态。测试覆盖父子独立、后代保留、清理及TID复用无残留；两模块全套通过。重建三tags程序后Dynarmic/hy×9.1.16/9.3.70四项签名通过，旧版mask仍01180000000000ff000502000000；原始JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round71.json`。本轮未宣称完整clone ABI、exit/exit_group区分或信号递送完成；新增状态测试为kernel层单测，尚需专门native继承/退出探针。

- 第70轮最终集成：JNI local/global引用生命周期、class缓存和ObjectArray对象保活已接线；futex限制唤醒数/bitset筛选及清理等待状态，VFS Exists/Read resolver优先级统一；getrandom、随机设备read/readv、prctl SET/GET_NAME和rt_sigprocmask已接入公共入口。D05修复地址溢出/三接口路径/发布无效指针；D15只完成版本静态入口核对，动态分支覆盖仍未完成。最终signed三tags TestNative全过，Dynarmic高地址内容原生测试过；最终hy两版sign再验通过。剩余：实际CPU统计、完整pthread/clone/信号递送、JNI frame/weak refs、画像全链一致性、文件身份/SIGBUS、socket/poll阻塞模型、ART动态覆盖仍未完成，不能把本轮并行启动等同16项全部验收。

- 第70轮权限修复：D01–D16已全部启动独立审查/实现。hy第63轮缺陷获得实质修复：启用4KiB stage1页表（48bit VA→36bit低IPA）、独立R/W/X、TLBI，删除guest异常自动补页与高地址LDR伪成功。真实硬件read/write/exec撤销/unmap、同16KiB宿主页子页隔离/regrant、X-only和AT_RANDOM内容全通过；两版hy签名通过（9.1.16 mask基线不变，9.3.70 256/177/12），原始JSON `/tmp/qsign-hy-{9.1.16,9.3.70}-round70.json`。根因同时定位auxv高地址映射失败被忽略及Dynarmic far_pages读零，均已修复；仍需最终整批回归。W无R明确拒绝、vector地址保留、单实例限制保留。

- 第68–69轮批量推进：第68轮当前三tags产物hy两版签名与三后端JNI/syscall/maps/TLS集成通过。第69轮并行完成：(1) JNI Get/SetByteArrayRegion按signed jsize及64位end验证，越界异常、空区间不访问内存、Set短读/错误不修改数组，新增dispatcher测试；(2) 文件mmap offset+roundedLength溢出在MAP_FIXED拆除前返回EOVERFLOW，新增原映射/数据/文件偏移不变及高偏移拆分测试；(3) DONTNEED部分页写失败也尝试FlushCache，新增失败副作用、预检与EOF测试，仍不保证事务回滚/SIGBUS。两模块全套通过，最终三tags产物Dynarmic/hy两版四项签名ok/合法非空三字段/旧版mask基线全过，JSON `/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round69.json`。
  hy严格数据异常实验：删除自动补页/稀疏读取伪成功路径后，新增未映射完整宿主页LDR测试通过且9.1.16可签名，但9.3.70失败于pc=0x187b4890、va=0x7fc15207d8、insn=0xf86b7929。实验精确撤回，不计完成；新增负向测试保留为已知失败，连同第63轮子页权限失败均未skip。后续须定位高地址读取来源并实现4KiB隔离，不得用通过签名替代权限验收。

- 第67轮D14：hy MemMap在更改页账本前拒绝非4KiB对齐地址/长度、回绕和非法prot；MemUnmap同样拒绝未对齐范围，避免按子页向下覆盖。新增非法map/unmap请求不改变账本的测试；hy定向与两模块常规全套通过。本轮尚未构建签名回归，最新hy签名证据仍第65轮，需后续补验新增入口校验与loader兼容性；第63轮直接访存权限失败项仍未解决。

- 第66轮D14：撤回未能证明必要的add操作合并试改。修复mapped在最高地址子页检查时步进回绕问题，改为处理完最后覆盖页即返回。新增最高页单字节/页内范围、越界末端、空范围、前页缺失测试；hy定向测试和两模块常规全套通过。本轮未重跑签名（最近hy第65轮），第63轮直接guest权限缺口依旧未解决。

- 第65轮D04/D14：hy MemProtect增加4KiB地址/长度对齐、保护位合法性、完整映射范围验证；mapped拒绝地址回绕，非法请求不改账本。更新过时no-op注释，明确当前只保证账本而非直接CPU子页权限。新增五类非法保护范围及有效范围测试，hy账本测试和两模块常规全套通过；三tags签署程序hy两版live maps签名通过，三字段合法非空hex、9.1.16 mask基线不变。第63轮直接读取失败项仍未修复，不宣称hy权限验收完成。

- 第64轮D04/D14：确认hy stage-1 MMU关闭。修复独立账本bug：remove同宿主页多个4KiB子页时，原实现删除首个子页即计算宿主页状态且跳过后续重算；改为全部删除后按受影响宿主页统一重算，防止完整解除映射未释放宿主页/残留权限。新增完整16KiB移除再映射、移除三个RW子页后剩余R子页权限两项测试通过；两模块常规全套通过。三tags签署产物hy两版live maps签名通过/三字段合法非空/旧版mask基线不变。此修复不解决第63轮子页直接读权限缺口，失败测试仍需修复。

- 第63轮D04/D14 hy直接访存失败证据：新增TestNativeGuestReadPermissionsHypervisor，签署测试程序后执行真实LDR；readable通过，none错误成功返回0、revoked错误成功返回42、unmapped错误成功返回42，测试明确失败未skip。根因检查：hypervisor_cgo MemProtect是仅账本no-op；C hv_mem_protect按OR放宽而非替换；16KiB宿主页共享4KiB guest子页，未映射子页仍可能由宿主页残留提供数据。修复需要guest 4KiB权限隔离机制而非单纯vm_protect；新增测试目前是未解决回归，三tags全TestNative不可宣称通过。先前hy syscall校验/JNI/sign通过不覆盖此缺口。本轮运行时未改，未重复签名。

- 第62轮D06/hy：提取真实fiber TLS/errno测试体，增加Hypervisor平台/tag入口；entitlement签署后三后端实际测试通过。hy执行MRS TPIDR_EL0、错误clock syscall及ret，两个fiber各自errno正确，其他fiber与主线程哨兵不变，主线程TLS/errno地址恢复。此为直接构造fiber验收，bionic pthread/clone布局仍未完成；运行时未改，未重复签名。

- 第61轮D05/hy：为文件mmap实时maps原生测试增加Hypervisor平台/tag限定入口，签署测试二进制后实际三后端通过。验证guest openat/mmap/close/mprotect/munmap/MAP_FIXED后，VFS读取实时maps的文件名、偏移、保护分割和匿名替换；hy约0.03秒。运行时代码未变，未重复签名。仍未覆盖inode/device/deleted身份与文件SIGBUS。

- 第60轮D01/D02/D03 hy集成：为TestNativeTimesAndMincore提取共用测试体并增加Hypervisor平台/tag限定入口，entitlement签署后实际三后端运行全过。覆盖times空/非法输出与32字节结构，clock/timeval/timezone/rusage未映射/PROT_NONE/只读/跨页错误，以及mincore映射驻留与解除映射ENOMEM。本轮仅测试；该结果验证syscall账本权限校验，不证明hy直接guest load/store故障行为或真实CPU统计。签名未重复。

- 第59轮D07/hy：JNI区间原生测试提取共用测试体，增加三tags+darwin/arm64限定的Hypervisor入口，保持普通双tags不要求hy。构建并codesign带hypervisor entitlement的测试二进制后，从emulator目录实际运行：hy、Unicorn、Dynarmic全部通过（约0.04/0.02/0.10秒）。验证函数表SVC、半代理单元、MUTF8输出边界与异常清除。此为JNI针对性测试，非新一轮签名矩阵或hy内存fault语义验收；运行时代码未修改。

- 第58轮D05：新增TestNativeFileMmapProcMaps，真实guest执行openat/mmap/close/mprotect/munmap/MAP_FIXED，Unicorn/Dynarmic均验证文件路径与00001000/00002000/00003000偏移、保护分割、解除映射消失和匿名替换清除文件名。此前FileMappingAt账本改动因此获得端到端证据；设备/inode仍固定00:00 0，deleted身份及文件截断/SIGBUS未建模。签名沿用第57轮Dynarmic双版本，未重复运行。

- 第57轮D05：ProcMaps读取kernel私有文件mmap账本，显示guest文件路径及对应文件偏移，不再把已知文件映射一律显示匿名；FileMappingAt安全处理空Context与偏移回绕。新增元数据测试覆盖mprotect分割、partial unmap尾部偏移、匿名MAP_FIXED替换清除来源。两模块全套与双tags构建通过，Dynarmic两版live maps签名/三字段/旧版mask基线全过。设备/inode与deleted身份仍未建模，下一步补真实文件mmap到ProcMaps的端到端测试。

- 第56轮D14：新增TestNativeReturnBoundaryAndFaultRecovery，在同一实例反复交替正常ret和br到未映射地址，检查正常PC精确为sentinel、非法跳转必须错误且PC不可伪装为sentinel、故障后再次调用可正常返回。Unicorn/Dynarmic均通过，确认第55轮规范化不会残留returned_to_until状态或吞掉普通取指故障。本轮仅测试，签名沿用第55轮，无新增运行时修改。

- 第55轮D06/D14：新增双后端真实fiber测试，执行clock syscall返回EINVAL、MRS TPIDR_EL0并写回自身TLS，检查两fiber errno隔离和主线程TLS/errno恢复。初测Dynarmic返回哨兵后PC=sentinel+4导致scheduler错误标记Sleeping；shim记录NoExecuteFault的准确哨兵返回，在Run结束后规范化PC为until，非哨兵fault不变。修复后全TestNative双后端通过、两模块全套通过，Dynarmic两版live maps签名全过/合法非空三字段/旧版mask基线不变。此为直接构造fiber测试，非bionic pthread/clone完整验收。

- 第54轮D06：新增TestFiberErrnoValuesSurviveSwitches，在scheduler slice中调用host __errno和kernel Dispatch，验证A错误EINVAL不污染B、B成功仍零、两线程切回后各自错误保留、主线程77哨兵及指针恢复。与已有TLS/errno选择测试一起通过。本轮仅测试，未重跑签名；这是mock后端调度测试，尚非真实bionic pthread/clone TLS布局验收。当前kernel Dispatch主动写errno的兼容模型未改变。

- 第53轮D07：新增TestNativeJNIStringRegions，通过实际JNIEnv函数表取stub并由CallFunc执行SVC，验证UTF16半代理单元/MUTF8 NUL+代理对写入与前后哨兵，负长度后ExceptionCheck/ExceptionClear；Unicorn/Dynarmic均通过。已有TestNative|TestJNI双tags回归通过。本轮仅添加测试，运行时代码不变，签名证据沿用第52轮，未重复执行；完整未配对代理项存储等D07剩余事项仍在。

- 第51–52轮D07：修复GetStringRegion/GetStringUTFRegion按rune错误截取，改为UTF-16单元索引；UTFRegion输出Modified UTF-8，不追加尾零；允许区间截出半个代理对且保留单元编码，负jsize/越界/加法溢出抛StringIndexOutOfBoundsException而不写。新增9个JNI分派测试，检查写入内容、边界哨兵及异常。两模块全套、双tags构建通过；Dynarmic两版live maps签名通过、三字段合法非空hex、9.1.16 mask基线不变。完整字符串对象仍Go string，NewStringUTF未配对代理项仍未支持，不能据此标记D07完成。

- 第50轮D02集成：扩展TestNativeTimesAndMincore，真实guest SVC覆盖clock_gettime/gettimeofday(timezone)/getrusage的未映射与PROT_NONE输出、mprotect后只读输出、rusage跨不可写页；成功clock/rusage检查16/144字节边界保留及纳秒范围。Unicorn/Dynarmic两后端全部通过，包含原times/mincore测试。本轮仅测试修改，不重复签名，运行时基线仍第49轮Dynarmic两版、第47轮hy、第45轮Unicorn。CPU实际统计仍未完成，不能将输出ABI/权限通过等同于CPU模型验收。

- 第49轮D01/D02：clock_gettime/gettimeofday/timezone/getrusage输出统一增加Space可写范围校验，避免宽松宿主MemWrite绕过guest权限。新增五类输出的未映射、只读、跨只读边界、回绕、恰好边界测试，失败不得写内容；修正旧单测为输出建立映射。两模块全套与双tags构建通过；Dynarmic两版live maps签名均通过，三字段合法非空hex，9.1.16 mask保持基线。未改变CPU零计数模型，尚需真实guest clock/rusage测试与CPU统计实现；本轮未重跑hy/Unicorn签名。

- 第48轮D01/D03：新增真实ARM64 syscall集成TestNativeTimesAndMincore，覆盖tms32字节写回/边界保留/空指针、非法times指针，PROT_NONE两页mincore和unmap后ENOMEM。初测Dynarmic非法times指针错误成功，修为通过Space检查完整32字节可写范围后再宿主写；双后端复测全过，两模块全套通过。Dynarmic两版live maps签名均通过、三字段合法非空、旧版mask基线不变。CPU计数仍为明确零模型，不等于真实CPU accounting；mincore仍是映射即驻留模型。下一轮补times跨边界/只读输出等错误测试及同类时钟输出指针检查；hy最近第47轮。

- 第47轮D04：新增文件映射生命周期测试，通过部分unmap后的尾部偏移恢复、MAP_FIXED匿名替换不残留文件数据源、解除映射失败保留来源、最终清空账本验证；定向kernel测试全部通过，运行时代码未变。最新三tags产物含hypervisor entitlement，Dynarmic/hy × 9.1.16/9.3.70四项live maps签名全过，三字段合法非空hex且旧版mask均基线；本轮JSON未落盘。文件截断/SIGBUS与overlay路径身份限制仍在，Unicorn最新签名第45轮。

- 第46轮D04：增加Context私有文件映射账本，保留openFile对象/原始偏移，与成功munmap一起拆分移除；DONTNEED按文件偏移重载eager页面并零填尾部，fd关闭/复用不影响已有映射。匿名路径保持清零，未知来源仍EINVAL。测试验证私有脏数据恢复、fd删除/复用后仍取原文件；两模块全套通过，双tags构建、Dynarmic两版live maps签名均通过，三字段合法非空，9.1.16 mask基线不变，JSON `/tmp/qsign-{9.1.16,9.3.70}-round46.json`。后续需补partial unmap/MAP_FIXED替换测试、文件截断与SIGBUS边界；当前仍eager而非真正缺页重载，writable文件对象身份随overlay路径的限制仍在，未声称完整Linux mmap语义。

- 第44–45轮D04：匿名私有sysMmap增加mmap-anonymous来源标记（随Space分割保留），MADV_DONTNEED仅对该类映射按页清零、保留保护位并刷新代码缓存；文件/未知来源返回EINVAL而不损坏内容。局限：非匿名文件重载尚未支持，非Linux完整语义，驻留仍按eager模型。单测覆盖跨保护分割、尾页取整、邻页保留及文件不清零；新增真实ARM64 TestNativeAnonymousDontneed，guest mmap/madvise两后端全部通过。两模块常规测试通过；第45轮双tags构建并以live maps验证Unicorn/Dynarmic两版四项全过：退出0/ok=true/三字段合法非空hex，9.1.16 mask均01180000000000ff000502000000，9.3.70无Detection。JSON `/tmp/qsign-{unicorn,dynarmic}-{9.1.16,9.3.70}-round45.json`。hy未重跑，最后矩阵仍第40/42轮。

- 第43轮D04：madvise增加映射范围/空洞/页向上取整/长度溢出校验，未映射与地址回绕ENOMEM，取整溢出EINVAL；拒绝Linux未定义advice=5，零长度仍校验advice/alignment。新增9个边界用例，修正旧测试先建立真实映射。两模块全套通过，双tags构建成功，Dynarmic实时maps两版本签名均退出0/ok=true/三字段合法非空hex；9.1.16 mask保持01180000000000ff000502000000。产物`/tmp/qsign-{9.1.16,9.3.70}-round43.json`。MADV_DONTNEED内容丢弃、其他advice语义仍未完成，本轮只验收范围错误语义；hy/Unicorn最近矩阵第40/42轮，未重新宣称全引擎验收。

- 第42轮三后端矩阵完成：单独sample显示Unicorn主要运行guest store/DC ZVA及地址翻译，不支持卡在缓存清理的判断。继续使用第40轮同一三tags二进制、live maps、各110秒上限串行验证：Unicorn 9.3.70于37.95秒退出0，9.1.16于38.51秒退出0，两者ok=true；旧版mask=01180000000000ff000502000000，三字段分别76/176/12与256/177/12。完整JSON`/tmp/qsign-unicorn-{9116,9370}-round42.json`，结合第40轮Dynarmic/hy四份JSON逐份assert ok、合法非空hex三字段和旧版mask，六项全过，汇总`/tmp/qsign-round42-matrix.json`。纠正20/25秒不足的时限误判；本轮无代码修改。该矩阵仅证明此输入下签名和旧版位检测，D01–D16剩余语义/覆盖仍未完成。

- 第41轮Unicorn对照：尝试仅TB_REMOVE_CACHE失效protect范围，真实revoked-read测试失败（仍返回42），已完全撤回范围失效试验，恢复第40轮全量FlushCache，未降低测试要求。随后旧第29轮与第40轮程序同环境Unicorn/9.3.70/live maps各25秒运行均超时（并行对照，存在资源竞争，不能当性能定量）；因此不能将Unicorn超时归因于第40轮新改动。下一轮应单独采样Unicorn阻塞位置并检查较早已有行为。此轮无新增功能修复；Dynarmic/hy成功矩阵仍第40轮。

- 第40轮D04/D14：新增真实guest STR与预热后撤销执行/解除映射测试，发现Unicorn protect不清旧TB、Dynarmic unmap不清旧JIT；分别加FlushCache/ClearCache后双后端全部读写执行与mprotect续跑测试通过，两模块常规全套通过。三后端实时maps矩阵：Dynarmic、Hypervisor各两版退出0/ok=true，9.1.16 mask均01180000000000ff000502000000，三字段76/176/12；9.3.70三字段256/177/12且无Detection。完整JSON保存`/tmp/qsign-{dynarmic,hypervisor}-{9.1.16,9.3.70}-round40.json`。Unicorn两版均20秒超时，需排查新增全量FlushCache性能/执行影响，未宣称六项全过。新增测试仍保留严格断言，未放宽权限。

- 第39轮D14修复：确认本地Dynarmic ClearCache发出HaltReason::CacheInvalidation，旧dyn_emu_start忽略Run返回原因而提前报告成功；新增仅纯CacheInvalidation的续跑循环，不吞guest fault/显式Stop。新增TestNativeMprotectResumesGuest，guest SVC mprotect后必须执行mov x0,42再ret；与四种读权限测试在Unicorn/Dynarmic全部通过。实时maps签名恢复：9.1.16退出0/ok=true/4.49秒/mask=01180000000000ff000502000000；9.3.70退出0/ok=true/4.66秒/无Detection。两模块常规全套通过，权限没有降级。此轮签名JSON未落盘，三字段长度尚未单独断言；下一轮应保存完整三引擎矩阵并继续补写/执行权限和缓存失效边界测试。hy最近成功第35轮。

- 第38轮D14：诊断新增首次写fault与读取1024次时的16条指令字。运行6秒未出现读写fault；0x1312da78处指令字匹配assets libc的0x68a78，位于__pthread_mutex_lock_with_timeout的futex返回判断，推得本次libc基址0x130c5000。日志`/tmp/qsign-round38-trace.log`。主线程FUTEX_WAIT让出调度的对照实现两版本仍各20秒超时，故撤回该试验修改，不作为修复。对照构建和两模块常规测试通过；尚需定位持锁者及futex路径，未宣称exclusive store失败。hy成功基线仍第35轮。

- 第37轮D14：新增GONIDBG_DYN_READ16_TRACE显式开关，每线程按2次幂稀疏采样MemoryRead16。12秒有界9.1.16实测：addr=0x131a39b8/value=2/报告PC=0x1312da78持续重复，计数达16777216；日志`/tmp/qsign-round37-read16.log`。已确认重复状态读取，但PC可能是JIT块入口，尚未建立module base与函数对应，不能断言互斥锁或exclusive store失败。下一步需采集模块映射/块指令与状态更新路径。修正新增日志最初的未排序计数表达式，重新双tags构建无该警告；两模块常规测试通过。签名仍超时，未绕过权限，hy成功基线第35轮。

- 第36轮D14：新增显式GONIDBG_DYN_FAULT_TRACE诊断，记录首次受限读取的地址/大小/PC，默认静默；9.1.16运行12秒超时且无读取fault日志，不能证明无其他异常。仅加-O2构建对照，两个版本仍各25秒超时，未恢复签名；本地JIT源码确认exclusive-read通过global_monitor ReadAndMark调用MemoryRead16，需继续定位执行循环，不能把采样符号直接当性能根因。两模块常规测试/双tags诊断与O2构建通过；没有降低权限。Hypervisor成功基线仍第35轮，Dynarmic完整成功仍第29轮。

- 第35轮hy验收：复制第34轮三后端程序到`/tmp/qsign-compat-hy-round35`，使用`codesign --force --sign - --entitlements /tmp/qsign-hypervisor-entitlements.plist`添加com.apple.security.hypervisor=true，验证签名后实跑。实时maps下Hypervisor 9.1.16退出0/ok=true，11.14秒，mask=`01180000000000ff000502000000`，sign/extra/token字节=76/176/12；9.3.70退出0/ok=true，1.19秒，三字段=256/177/12，无Detection对象（不宣称其位检测通过）。产物`/tmp/qsign-9.1.16-hy-round35.stdout`、`/tmp/qsign-9.3.70-hy-round35.stdout`。更新源码过时的ad-hoc签名拒绝说明；未修改系统安全策略。Dynarmic签名超时仍待修，Hypervisor自动物化未映射页等权限语义缺口仍在，签名通过不等于后端完整兼容。

- 第34轮D14：新增hv_init_error，在owning线程立即读取hv_new状态并释放半初始化engine，防止host写覆盖原错误；两版本Hypervisor确认根因均为hv_vm_create返回0xfae94007（HV_DENIED），退出1、尚未签名。新增初始化失败后重试测试，两次均准确报告DENIED而非单实例占用；该测试通过仅代表错误传播/清理正确，不代表Hypervisor可运行。三tags构建和两模块常规测试通过。后续需验证具备Hypervisor entitlement的签名产物或受支持启动方式；Dynarmic超时仍待修复，最后完整sign基线第29轮。

- 第33轮D14：hv_mem_map失败时复制engine错误到Go读取的全局缓冲，得到hv_vm_map(ipa=0x600ac000,16384,prot=7)返回0xfae94006；本机SDK定义为HV_NO_DEVICE。新增vm_ref检查避免在VM未创建时继续map，但两版本当前暴露`mem_write: 0x7fc1521fe9 is not mapped`，表明初始化原始错误还被更早的host写覆盖，仍需让hv_new失败立即返回而非继续初始化。三tags构建、两模块常规测试通过，Hypervisor两版本退出1，未签名成功；本轮未重复Dynarmic超时实验。最后完整签名基线仍第29轮。

- 第32轮D14/验证范围：将hy按项目hypervisor后端纳入验证，三tags构建成功；9.1.16和9.3.70均在初始化失败，报`map stubs: emu(hypervisor): mem_map: no detail`，均退出1，未到签名，不能归因于entitlement而无证据。Dynarmic两版本各25秒有界运行均超时；sample采样产物`/tmp/qsign-round32.sample.txt`显示MemoryRead16/guest_read与exclusive-read trampoline热点，需进一步区分慢路径成本与exclusive语义退化。本轮无功能修复；最近完整sign成功仍第29轮。所有实验进程已结束；下一轮优先定位这两项实际回归，不降级权限测试要求。

- 第31轮D04/D14：Dynarmic增加逐页权限表，存储ptbl与JIT access_table分离（仅RW进入快速数据路径），受限数据访问在callback校验；代码fetch检查EXEC，protect刷新缓存。双后端真实readable/NONE/revoked/unmapped和phdr遍历/嵌套测试全部通过；两模块无tags全套及双tags构建通过。但新版二进制9.1.16 sign约一分钟仍高CPU未产出，已取消任务bash-3306；9.3.70串行任务未执行，不宣称签名通过。优先排查权限带来的慢路径/缓存清理执行退化；最后完整签名基线仍第29轮。后端输入范围校验、写/执行专项测试、unmap代码缓存、fault时精确停止与guest信号仍不完整。

- 第30轮D04/D14：新增双tags TestNativeGuestReadPermissions，真实ARM64 ldr测试readable/PROT_NONE/mprotect撤销/munmap。Unicorn四项通过；Dynarmic仅readable通过，后三项错误地成功（0/42/0），测试明确失败、未skip。定位dyn_shim.cpp：dyn_mem_map忽略prot，dyn_mem_protect是no-op，MemoryRead直接读Mem且未映射返回零。下一步必须修后端权限账本、fast page table旁路与fault传播，不能以Space/mincore/sign成功替代真实权限验收。本轮仅新增测试，未修改后端，也不声称全套通过；最后成功签名基线仍第29轮。运行双tags权限测试当前预期暴露该缺陷并退出1。

- 第29轮D04：新增MmapChecked，非固定syscall分配跳过已有固定区域并校验长度/地址溢出，失败不改游标和账本。新增固定区冲突、零长度和溢出测试；两模块全套/双tags构建/实时maps Dynarmic两版本通过，9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-live-round29.json`、`/tmp/qsign-9370-live-round29.json`。旧内部Alloc/Mmap调用仍未迁移，guest地址宽度限制及释放区复用未实现。

- 第28轮D04：私有文件mmap按fd快照/overlay与页对齐offset复制内容，不改变文件pos；匿名映射忽略fd，无效fd返回EBADF，不支持的目录/pipe/chardev返回ENODEV。新增文件内容/偏移/位置保持测试，修正旧匿名测试补MAP_ANONYMOUS标志。两模块全套/双tags构建/实时maps Dynarmic两版本回归通过，9.1.16 mask仍`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-live-round28.json`、`/tmp/qsign-9370-live-round28.json`。仍是eager私有快照：越EOF整页SIGBUS、共享映射、fd访问模式、文件映射maps元数据尚未实现。

- 第27轮D04：mmap校验零长度/取整溢出/非法prot/固定地址对齐与溢出；MAP_FIXED复用munmap交集逻辑，映射失败回滚新Space记录并返回ENOMEM；去掉隐式ProtRead，PROT_NONE按原值传给backend。新增错误与回滚测试；两模块全套/双tags构建及实时maps Dynarmic两版本回归通过，9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-live-round27.json`、`/tmp/qsign-9370-live-round27.json`。文件映射/flags全语义、非固定分配器边界和后端真实访问权限仍待完善。

- 第26轮D04：munmap增加对齐/零长度/溢出校验；按已有映射交集解除，允许空洞和长度向上取页；backend成功后才更新Space，失败返回EINVAL。新增失败不丢记录、空洞、部分unmap与无效参数测试。两模块全套/双tags构建通过，实时maps的Dynarmic两版本sign通过；9.1.16 mask仍`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-live-round26.json`、`/tmp/qsign-9370-live-round26.json`。多交集后续backend失败时已成功段不回滚，账本与backend逐段保持一致；不是整次原子回滚。

- 第25轮D05：双引擎原生测试扩展嵌套dl_iterate_phdr，外层2次、内层合计4次，内层返回后仍能读取外层info并累加两个正确module base；全部快照回收，SP/X23恢复通过。初版使用未暴露的RegX19等导致编译失败，改为可用寄存器后通过；x19-x22由嵌套流程间接覆盖，尚无逐个哨兵测试。仅测试变更，最近签名验收沿用第24轮。

- 第24轮D05：桥在guest栈保存快照基址，退出时第二个SVC回收独立phdr-snapshot映射，保持callback返回值；分配/写入失败回滚。双后端原生测试确认遍历和提前返回后无残留快照记录；两模块全套、双tags构建通过；实时maps的Dynarmic两版本sign通过，9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-live-round24.json`、`/tmp/qsign-9370-live-round24.json`。限制：异常中止/longjmp未清理；当前Space单调分配器不复用已释放虚拟地址；嵌套/寄存器专项测试仍待补。

- 第23轮D05：新增双tags原生回调测试，实际在Unicorn与Dynarmic执行ARM64桥和callback；2模块遍历计数=2、callback data传递、返回7时计数=1并原样返回均通过。初次测试缺AssetRoot失败，配置仓库assets并隔离boot模块后通过。只有测试改动，不重复sign（最近第22轮）。嵌套/寄存器保存专项测试及快照回收仍待补。

- 第22轮D05：dl_iterate_phdr解析为ARM64 guest bridge，保存callee-saved寄存器/LR，经SVC取得连续32-byte快照，BLR调用callback(info,size,data)，非零结果提前返回；不嵌套backend.Start。两模块全套、双tags构建通过；实时maps下Dynarmic两版本回归通过，9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-live-round22.json`、`/tmp/qsign-9370-live-round22.json`。仍需独立机器码回调测试验证遍历/早停/嵌套，以及处理每次快照分配的回收；sign成功不等于该桥在样本中实际被调用。

- 第21轮D05：新增programHeaderInfo，按dl_phdr_info前32字节ABI写入模块基址、guest路径、实际映射PHDR地址和数量；校验ELF64 56-byte phdr、完整表、映射归属及可读权限，unmap/权限撤销后拒绝发布。测试覆盖地址、名称、数量和生命周期；两模块全套通过。尚未把该快照接入dl_iterate_phdr回调（回调需要安全的guest函数调用桥），未改变guest行为，本轮不重复sign。

- 第20轮D05：loader保存完整ProgramHeaders、e_phoff/e_phentsize；新增MappedPHDR按文件偏移推导映射虚拟地址，要求整个表在文件支持的PT_LOAD内，拒绝BSS/截断/溢出。新增非零段偏移、跨file边界和溢出测试；两模块全套通过。尚未接入dl_iterate_phdr回调，guest行为未改变，本轮不重复sign；最近运行仍第19轮。接入回调需处理当前单CPU后端不能在SVC中直接嵌套Start的问题。

- 第19轮D05：新增显式实验开关QSIGN_LIVE_MAPS=1，让QSign resolver放行/proc/self/maps至实时VFS；默认仍fixture。新增开关/默认fixture测试，runtime测试及双tags构建通过。实际Dynarmic实时maps实验9.1.16 mask仍`01180000000000ff000502000000`，两版本ok=true、三签名字段非空、退出0；产物`/tmp/qsign-9116-live-round19.json`、`/tmp/qsign-9370-live-round19.json`。这证明当前样本可运行，不证明所有maps检查已覆盖；phdr接口和文件元数据仍需完善后再决定默认切换。

- 第18轮D05：新增Emulator.ProcMaps，从实时Space和模块PT_LOAD生成范围/权限/段偏移，使用GuestPath；VFS每次open重新生成，应用resolver仍优先。新增protect拆分偏移、unmap失效、生成器刷新及fixture覆盖测试；两模块全套测试通过，新增VFS测试通过。QSign仍使用既有fixture所以未改变其maps输入，本轮未重复sign，最近运行验收为第17轮。device/inode、BSS文件与匿名页区分、其他模块路径仍未完整建模；下一步需测试QSign切换实时maps与phdr调用。

- 第17轮D05：新增Config.ModuleGuestPath回调，在LoadModule完成/init之前设置guest路径；QSign主库使用已有profile.NativeLibraryDir + /libfekit.so，与ApplicationInfo和VFS映射共用路径来源，其他模块暂保持basename。两模块全套测试、双tags构建、Dynarmic两版本回归通过；9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-dyn-round17.json`、`/tmp/qsign-9370-dyn-round17.json`。maps仍来自fixture，地址和phdr统一未完成。

- 第16轮D05：loader保留符号Visibility和Section，dladdr过滤hidden/internal及保留节索引（ABS等不冒充普通load-bias符号）；允许protected。新增可见性/绝对符号测试，两模块全套测试、双tags构建与Dynarmic两版本回归通过，9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-dyn-round16.json`、`/tmp/qsign-9370-dyn-round16.json`。maps/phdr与guest路径仍待完成。

- 第15轮D05：Image.Syms实际保留ELF符号大小（仅Exports缺失），dladdr改用动态符号范围，返回函数内地址对应的函数起点；零size只匹配入口，排除未定义/local/TLS，确定性处理重叠。新增范围末端、零size及过滤测试。两模块全套测试、双tags构建、Dynarmic两版本回归通过：9.1.16 mask仍`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-dyn-round15.json`、`/tmp/qsign-9370-dyn-round15.json`。符号visibility/特殊节、guest绝对路径和maps/phdr统一仍待完善。

- 第14轮D05：注册host dladdr，以ModuleForAddress返回真实模块基址，写回ARM64四指针Dl_info；没有guest path配置时仅使用模块basename，不泄漏host Image.Path。缓存字符串，精确导出入口可返回符号信息；由于现有Exports缺size，不做不可靠的nearest符号推断。新增Dl_info布局/未知地址/host路径隔离测试。两模块全套测试、双tags构建、Dynarmic9.1.16/9.3.70回归通过，旧版mask保持`01180000000000ff000502000000`，新版三字段非空。产物`/tmp/qsign-9116-dyn-round14.json`、`/tmp/qsign-9370-dyn-round14.json`。guest绝对路径、符号范围及maps/phdr统一仍未完成。

- 第13轮D05：确认QSign maps由fixture resolver提供，gonidbg VFS默认maps为空；未发现Go侧dladdr/dl_iterate_phdr实现。新增ModuleForAddress基础查询，以当前Space映射和PT_LOAD段共同确定归属，排除LoadSpan空洞、已unmap及匿名替换；测试覆盖页尾、空洞、unmap与MAP_FIXED替换。两模块全套测试与双tags构建通过。该API尚未接入guest dladdr/maps，没有改变guest行为，本轮未重复签名；最近运行基线仍为第12轮。后续需实现guest路径/符号归属并选择maps发布策略。

- 第12轮D07：调度器为每fiber保存pending异常标志和对象，slice进入/退出切换VM当前异常，恢复main原异常。测试覆盖main异常不传入worker、worker跨slice保留、worker clear不影响main。测试初版缺kernel上下文导致测试panic，补齐后两模块全套通过；双tags构建与Dynarmic两版本回归通过，9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空。产物`/tmp/qsign-9116-dyn-round12.json`、`/tmp/qsign-9370-dyn-round12.json`。适用范围为当前单CPU协作fiber调度，不表示并发宿主线程访问VM已支持。

- 第11轮D07：NewStringUTF解析Modified UTF-8，GetStringUTFChars/Length按MUTF8编码，GetStringLength按UTF16单元计算；测试覆盖ASCII/NUL/中文/emoji及截断/非规范输入。当前Go string无法保留unpaired surrogate，临时拒绝并报告异常，此为已知未完成兼容边界，不宣称JNI全覆盖。两模块全套测试、双tags构建通过；Dynarmic9.1.16 mask保持`01180000000000ff000502000000`，9.3.70三字段非空，均退出0。产物`/tmp/qsign-9116-dyn-round11.json`、`/tmp/qsign-9370-dyn-round11.json`。

- 第10轮D07：删除Emulator独立pendingExc，Throw/ThrowNew/FindClass失败/GetMethodID拒绝/ExceptionCheck/Occurred/Clear统一到VM异常对象；Occurred返回真实boxed throwable。新增VM到JNI和JNI到VM、对象身份、clear测试。两模块全套测试和双tags构建通过，Dynarmic9.1.16 mask保持`01180000000000ff000502000000`；9.3.70三字段非空，均退出0。输出`/tmp/qsign-9116-dyn-round10.json`、`/tmp/qsign-9370-dyn-round10.json`。异常状态当前仍是VM级，后续需按线程隔离；Describe诊断输出和JNI其他语义未完成。

- 第9轮D06：fiber独立分配TLS和pthread结构空间，初始化self/thread指针，仅复制进程stack guard；每次slice在RestoreContext后显式设置TPIDR，退出恢复前值。新增TPIDR切换/恢复测试；两模块全套测试通过；双tags构建+Dynarmic两版本回归退出0、三签名字段非空，9.1.16 mask保持`01180000000000ff000502000000`。产物`/tmp/qsign-9116-dyn-round9.json`、`/tmp/qsign-9370-dyn-round9.json`。pthread内部tid/errno偏移和clone传入TLS仍待确认，不能声称完整bionic TLS兼容。

- 第8轮D06：每fiber单独Alloc errno，host __errno与kernel ErrnoAddr在slice内指向同一存储，退出恢复main；新增交替fiber/main指针选择测试。两模块测试通过，双tags构建成功；Dynarmic 9.1.16 mask仍为`01180000000000ff000502000000`，9.3.70正常产出签名，两者退出0。产物`/tmp/qsign-9116-dyn-round8.json`、`/tmp/qsign-9370-dyn-round8.json`。完整TLS/TPIDR/bionic线程结构仍共享，guest libc直接TLS errno路径尚待统一，D06不算完成。

- 第7轮：gettimeofday支持可选tv/tz、UTC timezone写回和backend错误；新增null、timezone长度和失败测试。smoke sign/energy路径增加QSIGN_ENGINE选择（默认unicorn），实际以dynarmic运行9.1.16/9.3.70，两者退出0且三签名字段非空；9.1.16 mask=`01180000000000ff000502000000`；9.3.70仍无Detection。内核/smoke包测试及双tags构建通过。产物`/tmp/qsign-9116-dyn-round7.json`、`/tmp/qsign-9370-dyn-round7.json`。严格guest EFAULT仍依赖统一映射/权限校验后续工作，不能仅靠backend写报错保证。

- 第6轮D02：clock_gettime区分REALTIME(含COARSE)、进程起点MONOTONIC/RAW/COARSE/BOOTTIME；没有suspend/NTP模型。CPU clocks暂为0，与times保持一致。getrusage不再把墙钟同时写入utime/stime，接受SELF/CHILDREN/THREAD和正确null错误。CPU及其他资源计量仍未完成；gettimeofday错误路径亦待补。新增时钟域、非法clock、写失败、rusage selector测试；两模块全套测试通过。双tags构建+Unicorn运行两个版本退出0：9.1.16 mask仍为`01180000000000ff000502000000`，sign/extra/token长度76/176/12字节；9.3.70长度256/177/12字节，仍无Detection。输出`/tmp/qsign-9116-round6.json`及`/tmp/qsign-9370-round6.json`。

- 第5轮版本回归：smoke的QSIGN_VERSION现在适用于sign-json等模式（原来仅compare-baseline）。使用QSIGN_SMOKE_FULL_JSON=1、双引擎tags构建、实际Unicorn、wtlogin.login、uin=10086、buffer=0A0B0C0D0E0F、seq=10001：9.1.16退出0且ok=true，memcpy捕获maskVal/bitVal/extractedHex均为`01180000000000ff000502000000`，符合已有正常基线；9.3.70退出0且ok=true、sign/extra/token非空，完整JSON仍无Detection，仅其他诊断字段，不能认定其位检测已验收。产物`/tmp/qsign-compat-9116-round5.json`、`/tmp/qsign-compat-9370-round5.json`。smoke包测试通过。目标文字中的0.3.70按此前上下文及配置的9.3.70执行；项目配置没有0.3.70。

- 第4轮：kernel mprotect增加对齐/prot/零长度/溢出/映射空洞检查；先改backend，成功后提交Space权限，backend失败不再污染账本。新增参数拒绝、backend失败不提交、子页长度向上取整和局部权限测试；gonidbg/qsign全套默认测试通过。旧module禁止去EXEC的参考兼容限制仍保留，尚需有检测输出的对照实验才决定变更。第4轮重新双tags构建+Unicorn sign，退出0、ok=true、三字段非空，`/tmp/qsign-compat-round4-sign.json`；debug仍为空，需下一轮检查完整JSON与hook覆盖。

- 第3轮：Space.Protect现在对部分region拆分，先检查完整映射范围，跨空洞失败保持原状态；新增测试，gonidbg全套测试通过。双引擎tags构建成功，smoke源码固定使用Unicorn；9.3.70 wtlogin.login sign退出0、ok=true、sign/extra/token非空，输出在`/tmp/qsign-compat-round3-sign.json`。debug为空，因此没有原始Detection对照证据；这不是Dynarmic运行验证，也不是检测通过证明。kernel mprotect仍有旧module特殊限制与忽略Space错误，D04未完成。
- 初始：建立收尾目标，开始D01；其余按依赖和代码冲突安排。每轮完成后更新此表与实测结果。
- D01：修正153/208编号并实现times的32字节tms写回、100Hz elapsed返回、null buffer和backend写失败处理；`go -C gonidbg test ./internal/kernel`通过。CPU/child accounting尚未实现，四项明确为0；setsockopt208暂沿用原成功stub，归D12；尚待sign集成验证。宽松backend对非法指针不报错的问题归D03/D04统一处理，不能据单个MemWrite成功声称完整EFAULT支持。
- D03实现：登记固定stack/TLS/stub及brk增长/收缩；新增mincore handler，采用mapped=>resident模型，检查对齐、溢出、映射空洞和vec可写范围并分块写回。新增PROT_NONE驻留、非整页长度、unmap空洞、只读/无映射vec、溢出及brk登记测试。`go -C gonidbg test ./...`与`go -C qsign test ./...`均通过（默认无显式引擎tags）；带引擎sign仍待验证。部分mprotect的Space更新仍不完整，归D04，可能影响后续vec权限判断。
- D03前置发现：固定stack/TLS/stub以及brk部分映射仅存在backend，未登记memory.Space；需先修补映射账本，才能可信验证mincore范围和vec。Space没有驻留状态，拟明确采用已映射页驻留的模拟模型，并保留其与真实Linux按需分页的边界。
