# QSec 潜在环境检测面审计

## 范围和证据规则

本清单覆盖本项目内可定位的潜在检测面：历史实验、9.3.70 已保存 trace、9.3.70 IDA 导出、Go 模拟器实现。它不是“所有二进制分支已证明可达”的声明。间接调用、运行时解密、未触发控制路径仍需动态验证。普通业务/运行库也使用同样接口；接口存在不等于已确认反模拟检测。

证据等级：**A** 历史对照实验影响 mask 或失败路径；**B** 9.3.70 trace 实际调用，尚未证明其用于判定；**C** 9.3.70 静态代码/函数指针存在；**D** 当前实现可观察差异或环境配置；**E** 仅字符串/导入/通用后续检查。等级可并存。历史 A 不自动适用于 9.3.70。

位编号：字节从 1 开始，组内从最高位到最低位 1–8；global bit 从 0 开始。不能把所有位统一解释为 1=异常。

## 已有因果证据

| ID | 检测面 | 等级 | 已有结果/限制 | 证据 |
|---|---|---|---|---|
| A01 | madvise 语义 | A/B | 第5组第8位、第8组第1位；不能因 malloc 调用多而排除 | [位表](<QSEC_MASK_BIT_DETECTION.md#L100>) |
| A02 | mmap/mprotect | A/B | 第8组第1、4位；两接口责任未拆分 | [位表](<QSEC_MASK_BIT_DETECTION.md#L114>) |
| A03 | TLS/auxv/VDSO/AT_SYSINFO_EHDR | A | 第8组第2位；9.1.55 raw be→fe | [位表](<QSEC_MASK_BIT_DETECTION.md#L128>)、[最终记录](<../qsign-9.1.55-memcpy-raw-syscall-auxv.md#L48>) |
| A04 | 模块 load_base | A | 第8组第1位；完整样本第2组18→1d也变化，不能遗漏；不证明随机地址本身更好 | [实验](<QSEC_MASK_BIT_DETECTION.md#L141>) |
| A05 | mkdir 语义及初始目录状态 | A | 第11组第6位；已存在应返回EEXIST，首次创建成功也可改变结果 | [实验](<QSEC_MASK_BIT_DETECTION.md#L203>) |
| A06 | JNIEnv/JavaVM 未使用槽位 | A | 9.1.55 第8组最低位 fe→ff 最终根因 | [最终实验](<../qsign-9.1.55-memcpy-raw-syscall-auxv.md#L313>) |
| A07 | QSec.doSomething 初始化 | A | 第10组第6/8位、第13组第7/8位，不能归咎引擎 | [实验](<QSEC_MASK_BIT_DETECTION.md#L54>) |
| A08 | DVM class/member ID/hash | A | BaseVM+DvmClass+SafeHash 恢复后 null gate 恢复；未细分单点 | [二分记录](<QSEC_MASK_BIT_DETECTION.md#L297>) |
| A09 | 私有探针文件 O_CREAT 行为 | A/B | 9.1.55 早期创建语义差异，后期库目录扫描才退出；不是扫描本身一定错误 | [记录](<../qsign-9.1.55-syscall-parity.md#L122>) |

历史文档冲突处理：第8组最后一位已由 A06 定位；旧“normalization 修好 ff”和中途“更可能是线程时序”的推测已被最终结论取代。时间、PID、UID、随机回放等实验只排除了它们对当时 fe→ff 的解释，不能证明整个库不检查这些输入。

## 内存与系统调用语义

| ID | 检测入口 | 等级 | 当前事实与可观察差异 | 位置 |
|---|---|---|---|---|
| M01 | mincore(232) | C/D | 真正的包装函数及函数表引用；当前无handler返回ENOSYS。可观察对齐、未映射范围、vec写回、驻留变化；不能用单次驻留位唯一识别unidbg | [包装](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/382968.c#L9>)、[指针0x7358D8](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/pointers.txt#L46065>) |
| M02 | mmap | A/B/D | 仅接受MAP_PRIVATE；忽略文件fd及内容和非FIXED hint；FIXED地址向下对齐；后端额外加READ；零长度/错误flags/文件映射/共享映射均是潜在差异 | [sysMmap](<../../gonidbg/internal/kernel/context_helpers.go#L232>) |
| M03 | mprotect | A/B/C/D | module去掉EXEC直接EINVAL；未对齐地址向下取整；更新memory记录与backend可能不一致。可以通过实际读写执行而非只看返回值验证 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L317>)、[静态包装](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/3956A4.c#L9>) |
| M04 | madvise | A/B/D | 只检查advice<=5和地址对齐；不检查范围、不落实DONTNEED等内存效果 | [实现](<../../gonidbg/internal/kernel/context_helpers.go#L260>) |
| M05 | munmap | B/D | 忽略backend错误并返回成功；无效范围、部分unmap、重复unmap、maps同步可区分 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L311>) |
| M06 | mremap(216) | D | 无handler；本次未证实二进制调用/导入，不应与mincore静态证据等同 | [dispatch表](<../../gonidbg/internal/kernel/syscall.go#L154>) |
| M07 | brk | B/D | 固定0x30000000；直接backend映射与Space记录可不同步 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L250>) |
| M08 | 页大小、映射/ELF/proc一致性 | A/C/D | getpagesize/sysconf/auxv、maps/smaps、真实页权限、文件映射内容可交叉检查 | [导入](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/imports.txt#L5>) |
| K01 | 未实现syscall矩阵 | D/E | 不限于声明的常量，任何无注册nr都ENOSYS；包括ptrace、process_vm_readv、seccomp、fcntl、dup、getresuid/gid、socket查询等。这里只是缺口候选，不能声称全部被libfekit调用 | [Dispatch](<../../gonidbg/internal/kernel/context_helpers.go#L162>) |
| K02 | 原始SVC vs libc errno | B/C/D | Dispatch直接写TLS errno；真实原始syscall一般只返回负errno，由libc wrapper改TLS。可比较成功sticky errno、失败errno及线程隔离 | [errno实现](<../../gonidbg/internal/kernel/context_helpers.go#L197>) |
| K03 | 无效用户指针/EFAULT | D | 多处忽略MemRead/MemWrite错误仍成功；readCStr把读取失败当结束。空/未映射/跨页指针会暴露差异 | [readCStr](<../../gonidbg/internal/kernel/context_helpers.go#L338>) |
| K04 | prctl SET/GET及非法选项 | B/C/D | 所有option直接成功；9.3.70静态有PR_GET_NAME(16)，trace已见SET_NAME与SET_VMA。GET未写buffer、非法option成功是差异；GET_NAME代码用于AttachCurrentThread名字，不自动等于反调试 | [表](<../../gonidbg/internal/kernel/syscall.go#L165>)、[native](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/16D954.c#L25>) |
| K05 | uname | B/D | release直接含4.14.117-gonidbg，其他字段固定；可与属性/cpuinfo/内核能力交叉比较 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L352>) |
| K06 | sysinfo、affinity、prlimit | D | uptime=1000、RAM=4GB、进程数64、8 CPU mask；prlimit不实际设置新限制。与meminfo/proc/sysconf不一致可观察 | [sysinfo](<../../gonidbg/internal/kernel/syscall_filesystem.go#L365>)、[affinity](<../../gonidbg/internal/kernel/syscall_system.go#L8>)、[prlimit](<../../gonidbg/internal/kernel/syscall_filesystem.go#L481>) |
| K07 | uid/euid/pid/ppid/tid | B/D | 固定或配置值；euid=uid；可与Java myUid/package UID、proc身份和线程TLS交叉检查 | [身份](<../../gonidbg/internal/kernel/context_helpers.go#L38>) |

## 时间、随机、CPU计数和资源

| ID | 检测入口 | 等级 | 事实/限制 | 位置 |
|---|---|---|---|---|
| T01 | clock_gettime | B/C/D | native含clock IDs 0/1/2/3/7；第81轮复核：kernel已区分realtime、monotonic/boottime和CPU时钟，coarse量化1ms；CPU IDs 2/3保持显式零计数模型，非真实CPU统计。跨时钟差值、睡眠与CPU消耗关系仍可区分；频繁采样也可能是混合种子 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L281>)、[thread CPU](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/35F0D0.c#L16>)、[boottime](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/35FFA4.c#L16>) |
| T02 | times(153) | B/C/D | 历史清单误叫setsockopt的问题已修正（setsockopt为208）。native实际混合times返回值及utime/stime/cutime；当前153写32字节tms零CPU字段，返回100Hz elapsed ticks（Epoch模式固定100）；不代表实际CPU计数 | [native](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/35B7BC.c#L16>)、[错误常量](<../../gonidbg/internal/kernel/syscall.go#L27>) |
| T03 | getrusage | B/C/D | native读取nvcsw/nivcsw/minflt并移位异或；第81轮复核：当前SELF/THREAD/CHILDREN均写144字节零统计，不再把墙钟重复填入utime/stime；缺少实际CPU与资源计数，混合字段仍为0。不能把此函数直接解释成阈值检测 | [native](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/35B83C.c#L15>)、[实现](<../../gonidbg/internal/kernel/context_helpers.go#L584>) |
| T04 | CNTVCT_EL0 | C | 无需syscall即可读取硬件计数，与clock/frequency/运行量可比较；未证实本次动态命中或判定位 | [native](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/35F424.c#L9>) |
| T05 | nanosleep/clock_nanosleep | B/D | nanosleep最多睡250ms且总成功；clock_nanosleep复用它但ABI参数位置不同；非法timespec、absolute time、剩余时间与中断语义均需关注 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L155>)、[注册](<../../gonidbg/internal/kernel/syscall.go#L207>) |
| T06 | gettimeofday/time/epoch | B/D | 时间固定策略与单调/CPU时钟、boot时间、文件timestamp、Java时间交叉检查；单个时间样本不是反模拟证据 | [nowTime](<../../gonidbg/internal/kernel/syscall_filesystem.go#L271>) |
| T07 | getrandom | B/C/D | 输出由buffer地址和长度低字节递推决定；同地址同长度重复输出；flags和错误buffer未充分验证 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L299>) |
| T08 | /dev/urandom、AT_RANDOM、arc4random/rand | B/C/D | 文件快照可读到EOF/可seek、确定性配置、auxv随机与栈canary/多次读取一致性可观察。已回放实验未修复旧fe位，不代表所有用途被排除 | [resolver](<../../qsign/internal/runtime/qsec_methods.go#L190>)、[历史排除](<../qsign-9.1.55-memcpy-raw-syscall-auxv.md#L377>) |

## 文件系统、进程与设备内容

| ID | 检查目标 | 等级 | 关注点 | 位置 |
|---|---|---|---|---|
| F01 | /proc/self/maps | B/D | 第84轮改为默认实时maps，显式QSIGN_LIVE_MAPS=0才用历史fixture；实时模式按实际映射生成范围/权限/文件偏移，inode/deleted等身份仍未完整建模；不能把签名成功等同所有跨接口检测通过 | [resolver](<../../qsign/internal/runtime/qsec_methods.go#L219>) |
| F02 | /proc、cmdline | B/D | 目录只列一个PID；任意数字PID/cmdline均可返回同包名，存在性与枚举可能矛盾 | [目录](<../../qsign/internal/profile/runtime_failures.go#L79>)、[路径匹配](<../../qsign/internal/runtime/qsec_methods.go#L237>) |
| F03 | status/TracerPid、task、fd、exe/cwd | D/E | status模型、线程数/UID/PID，readlink只支持两个固定路径；task/fd枚举是后续覆盖项，未证明本次命中 | [readlink](<../../gonidbg/internal/kernel/syscall_filesystem.go#L377>) |
| F04 | smaps、mountinfo、mounts | E/D | 二进制字符串包含smaps/mountinfo及magisk mounts命令；字符串本身不是调用证明 | [字符串](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/strings.txt#L8706>)、[smaps](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/strings.txt#L9829>) |
| F05 | su/Magisk/BusyBox/KernelSU等 | B/E/D | su trace命中；其他有代码路径/包名字符串；区分root、插件与模拟器类别 | [路径策略](<../../qsign/internal/profile/runtime_failures.go#L10>)、[包名字符串](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/strings.txt#L8627>) |
| F06 | libhoudini.so | B/D | ARM翻译层特征，两种lib路径均实际探测，不专属于unidbg | [路径](<../../qsign/internal/profile/runtime_failures.go#L18>) |
| F07 | shamrock_config | B/D | 插件/自动化痕迹，不能等同unidbg | [配置](<../../qsign/internal/profile/runtime_failures.go#L55>) |
| F08 | /data/user/999、128、10..20 | B/D | 多用户/分身环境，ENOENT/EACCES及目录存在状态差异 | [规则](<../../qsign/internal/profile/runtime_failures.go#L43>) |
| F09 | CPU/sysfs、meminfo、proc/stat、SoC serial | B/D | 核数/频率/硬件/容量/启动时间与属性和sysinfo一致性；部分只在resolver存在 | [resolver](<../../qsign/internal/runtime/qsec_methods.go#L213>) |
| F10 | boot_id、SELinux attr/prev | D | 9.1.55晚期boot_id读取有记录；9.3.70本次命中另行确认；固定内容可成为跨会话指纹 | [resolver](<../../qsign/internal/runtime/qsec_methods.go#L230>) |
| F11 | APK、nativeLibraryDir、自身so、libart、系统sh/ls/libc | B/C/E | 安装路径、目录完整性、文件ELF与已加载内存对应关系；检查/采集目的需追调用 | [真实文件映射](<../../qsign/internal/runtime/qsec_methods.go#L305>) |
| F12 | .android_lq/system_android_l2、包私有随机名文件 | A/B/D | 内容、持久化、创建权限、open/stat/write和后续读取语义 | [resolver](<../../qsign/internal/runtime/qsec_methods.go#L255>) |
| F13 | mkdir重复创建 | A/D | VFS已有目录返回EEXIST，但仅在c.dirs创建的目录未同等检查，重复mkdir可能再次成功 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L13>) |
| F14 | rename/unlink/空路径 | B/D | rename固定ENOENT并记指针；后续同指针/空路径stat可成功；unlink永远ENOENT。这是参考兼容行为，不能误称真实Linux语义 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L31>) |
| F15 | openat/faccessat flags/dirfd/权限 | B/D | 忽略dirfd；access基本只测存在；O_CREAT未带O_EXCL也可能EEXIST；部分flags、mode没有落实 | [openat](<../../gonidbg/internal/kernel/context_helpers.go#L357>)、[access](<../../gonidbg/internal/kernel/syscall_filesystem.go#L64>) |
| F16 | stat/fstat/statx 元数据 | B/D | inode/dev/uid/gid/time多为0，模式固定；字符设备fstat按普通文件；statx mask声称字段有效但多数为空；多个API目录识别有差异 | [stat](<../../gonidbg/internal/kernel/syscall_filesystem.go#L75>)、[statx](<../../gonidbg/internal/kernel/syscall_system.go#L22>) |
| F17 | getdents64 | B/D | 固定条目/顺序，d_ino/d_off=0；可与stat和seek后的枚举交叉检查 | [编码](<../../gonidbg/internal/kernel/syscall_filesystem.go#L437>) |
| F18 | read/write/readv/writev/lseek/close | B/D | close坏fd仍0；write非可写/坏fd可能声称成功；writev固定追加、cnt截64；seek非法whence/负offset未规范拒绝；读取快照与writable overlay可能不一致 | [实现](<../../gonidbg/internal/kernel/context_helpers.go#L269>)、[seek](<../../gonidbg/internal/kernel/syscall_filesystem.go#L47>) |
| F19 | cwd/readlink/path归一化 | D | cwd固定/，符号链接与相对路径语义有限；目录fd+相对路径、dotdot、多斜杠、截断可检验 | [getcwd](<../../gonidbg/internal/kernel/syscall_filesystem.go#L472>) |

## socket、同步、信号与进程生命周期

| ID | 检测入口 | 等级 | 当前实现差异/限制 | 位置 |
|---|---|---|---|---|
| P01 | socket/connect | B/D | socket不校验domain/type/protocol；所有AF_UNIX connect成功；抽象socket首字节NUL被截成空名 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L175>) |
| P02 | send/recv/poll | B/D | sendto仅检查fd存在后报全长成功；recvfrom直接0；ppoll不写revents不等超时。服务存在性、协议响应与耗时可观察 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L215>) |
| P03 | ioctl/setsockopt及查询 | D/C | ioctl任何请求0；真实setsockopt(208)无handler，153是误名times；binder/设备ioctl等缺口只能列候选 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L498>)、[导入](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/imports.txt#L168>) |
| P04 | pipe2 | B/D | 忽略flags；空pipe读0，即使writer尚在；缺少内核阻塞/容量/backpressure模型 | [pipe](<../../gonidbg/internal/kernel/context_helpers.go#L470>) |
| P05 | futex | B/D | kernel直接0，实际需同时审计上层scheduler截获；不能仅凭此函数断言所有guest futex都无效 | [实现](<../../gonidbg/internal/kernel/syscall_filesystem.go#L146>) |
| P06 | clone/TID/TLS/robust list | B/D | clone仅VM+THREAD子集；set_tid_address不存地址，robust list仅成功；父子TID、退出清零、owner-died、TLS隔离可观察 | [clone](<../../gonidbg/internal/kernel/context_helpers.go#L568>)、[表](<../../gonidbg/internal/kernel/syscall.go#L161>) |
| P07 | signals | D/E | sigaction/procmask/altstack只返回0，不填旧状态；kill/tgkill/sigtimedwait无handler；信号送达、异常恢复、SIGSEGV/SIGILL探针未证实在本库使用 | [表](<../../gonidbg/internal/kernel/syscall.go#L154>) |
| P08 | priority/yield/exit | D | setpriority/yield总成功；exit和exit_group同handler；线程退出与进程退出差异需结合scheduler | [表](<../../gonidbg/internal/kernel/syscall.go#L172>) |

## ELF、装载器、TLS、CPU 后端

| ID | 检测面 | 等级 | 实现事实和潜在观察 | 位置 |
|---|---|---|---|---|
| L01 | 固定地址与分配顺序 | A/D | module首址0x12000000、固定间隙；stack=0xc0000000、TLS=0xd0000000、stub=0x60000000；mmap单调增长不复用空洞；跨运行和指针分布可见 | [装载](<../../gonidbg/emulator/emulator_runtime.go#L237>)、[内存](<../../gonidbg/internal/memory/memory.go#L60>) |
| L02 | ELF段/重定位/依赖 | D | PT_LOAD先RWX后恢复；仅部分AArch64 RELA类型；未知重定位失败；缺失导入生成返回0 stub。只有目标可达时才构成检测面 | [linker](<../../gonidbg/internal/loader/linker.go#L28>)、[导入stub](<../../gonidbg/emulator/emulator_runtime.go#L272>) |
| L03 | hook代码自检与符号归属 | C/D | 函数入口可被改为SVC;RET；JNI/stub每8字节相同形状；可与dladdr、dlsym、磁盘ELF、GOT、调用栈比较 | [Replace](<../../gonidbg/emulator/api.go#L196>)、[stub](<../../gonidbg/emulator/emulator_runtime.go#L284>) |
| L04 | auxv指针与payload | A/C/D | getauxval和/proc/self/auxv固定条目；AT_RANDOM含gonidbg-randseed；PHDR/ENTRY/BASE/SYSINFO_EHDR指针需与实际映射和ELF自洽；有auxv值不代表真正实现VDSO ELF | [auxv](<../../gonidbg/emulator/hostfns.go#L42>) |
| L05 | TLS/errno跨线程隔离 | D | 单一errno地址；新fiber未分配独立TLS或重设TPIDR，跨线程写读可能互相影响 | [初始化](<../../gonidbg/emulator/emulator_runtime.go#L128>)、[errno](<../../gonidbg/emulator/hostfns.go#L174>)、[fiber](<../../gonidbg/emulator/scheduler.go#L268>) |
| L06 | dlopen/dlsym/dladdr/phdr交叉验证 | C/D | 导入和native模块扫描存在；符号地址归属、返回结构、模块列表、文件路径、真实内存需一致；导入存在不证明所有分支命中 | [导入](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/imports.txt#L101>) |
| L07 | Dynarmic内存权限/未映射访问 | D | mprotect不落实；未映射读零、写可建页；高地址far_pages写路径与fast_page读取路径不同；需运行验证具体影响 | [backend](<../../gonidbg/internal/emu/dyn_shim.cpp#L167>) |
| L08 | Hypervisor页粒度和保护 | D | guest4K折算host16K并合并权限；MemProtect为no-op；可影响4K隔离与fault行为 | [保护](<../../gonidbg/internal/emu/hypervisor_cgo.go#L359>)、[页模型](<../../gonidbg/internal/emu/hypervisor_pages.go#L7>) |
| L09 | counter/频率/系统寄存器 | C/D | native确读CNTVCT；Dynarmic读ticks_total且cycle counting关闭，CNTFRQ等默认固定；Hypervisor仅在trap路径对counter返回0，未trap可能原生执行；不能统一声称恒0 | [native](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/35F424.c#L9>)、[Dynarmic](<../../gonidbg/internal/emu/dyn_shim.cpp#L239>)、[HV](<../../gonidbg/internal/emu/hv_shim.c#L697>) |
| L10 | exclusive/异常/缓存/浮点 | C/D/E | Dynarmic exclusive store处理、异常忽略、ISB/DC默认行为、浮点寄存器/NaN/舍入可形成后端差异。导出中有cache维护与FPCR/FPSR运行库代码，不能自动称专门检测 | [backend](<../../gonidbg/internal/emu/dyn_shim.cpp#L239>)、[cache函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/438738.c#L9>) |
| L11 | fiber栈/寄存器/调度 | D | 单线程合作调度、tid=pid+序号、固定stack形状、join/detach成功stub；worker fault可变成线程完成而非guest信号 | [scheduler](<../../gonidbg/emulator/scheduler.go#L114>)、[fault](<../../gonidbg/emulator/scheduler.go#L289>) |
| L12 | futex实际截获 | D | 上层WAIT检查值后park fiber，但main可能直接成功；WAKE唤醒全部同址线程，未遵守最大数量；BITSET/timeout语义不完整 | [实际路径](<../../gonidbg/emulator/scheduler.go#L334>) |

## JNI/Java/Android 与设备一致性

| ID | 检测面 | 等级 | 实现事实和潜在观察 | 位置 |
|---|---|---|---|---|
| J01 | JNI/JavaVM表布局与版本 | A/D | unused slots已置0；表256/16槽且只实现子集；GetEnv/Attach共用入口、请求JNI version未验证；函数地址和实现覆盖可探测 | [表](<../../gonidbg/emulator/emulator_runtime.go#L292>)、[槽清单](<../../gonidbg/emulator/jni_helpers.go#L54>) |
| J02 | 类/方法/字段ID | A/D | 当前Go ref从0x100、ID从0x70000001递增；intern key不包含static标记。历史unidbg hash问题不等于Go采用同样hash模型 | [DVM](<../../gonidbg/dvm/dvm.go#L100>)、[ID](<../../gonidbg/dvm/dvm.go#L200>) |
| J03 | FindClass/loadClass/成员缺失 | D | 固定白名单和Dc/Dte/Cbaz缺失；错误签名的AcceptMethod门控；反射、类加载器、异常种类可交叉比较 | [类配置](<../../qsign/internal/runtime/class_filters.go#L3>)、[方法规则](<../../qsign/internal/jni/default_handlers.go#L18>) |
| J04 | 继承和类型检查 | D | GetSuperclass基本固定Object，IsAssignableFrom/IsInstanceOf恒真；File/Context人为继承关系 | [dispatch](<../../gonidbg/emulator/jni_dispatch_handlers.go#L33>)、[File](<../../qsign/internal/jni/handlers_android_env.go#L111>) |
| J05 | 异常状态 | D | emulator和VM pending exception两套状态；部分底层ExceptionOccurred返回裸1；ExceptionDescribe清除；抛异常后仍返回对象等不一致可观察 | [JNI异常](<../../gonidbg/emulator/jni_dispatch_handlers.go#L283>)、[VM异常](<../../gonidbg/dvm/dvm.go#L157>) |
| J06 | ref生命周期/local frames | D | local/global同句柄、delete不回收；frame/capacity多为stub；引用种类和IsSameObject可测试 | [实现](<../../gonidbg/emulator/jni_dispatch_handlers.go#L103>) |
| J07 | 字符串编码与长度 | D | 普通UTF8替代Modified UTF8；length/region按rune而非UTF16；NUL、非BMP字符、边界和isCopy可区分 | [字符串](<../../gonidbg/emulator/jni_dispatch_handlers.go#L184>)、[region](<../../gonidbg/emulator/jni_dispatch_handlers.go#L329>) |
| J08 | 数组与调用ABI | D | Object[]忽略元素class，负长度改0、越界静默；release mode/arrays pin及A/V调用参数、浮点和>8参数不完整 | [数组](<../../gonidbg/emulator/jni_dispatch_handlers.go#L214>)、[参数](<../../gonidbg/emulator/jni_helpers.go#L21>) |
| J09 | Java线程调用栈 | D，9.1.55有调用记录 | 按sign/energy/initUin生成固定栈；版本分支固定类名；未知场景抛异常/panic；可看类名方法名、帧数与执行上下文是否自洽 | [栈](<../../qsign/internal/jni/handlers_java.go#L155>) |
| J10 | SDK/版本/包名/签名/APK/libraryDir | C/D | 多入口固定返回，QsecEst、Dtc、Context、签名MD5、文件路径、真实APK内容可互相核对；nativeLibraryDir位表末尾仅线索不是完整实验 | [Android入口](<../../qsign/internal/jni/handlers_android_env.go#L13>)、[QsecEst](<../../qsign/internal/profile/runtime_failures.go#L395>) |
| J11 | Android属性/root/verified boot | C/D | ro.debuggable/ro.kernel.qemu/ABI/model/brand/build/verified boot等；属性和Java Build、uname、CPU信息可能矛盾 | [属性](<../../qsign/internal/profile/runtime_controls.go#L92>) |
| J12 | 明确互相矛盾的fixture | D | display含test-keys而tags=release-keys；release/SDK与description不一致；security_patch=2077-2-29；设备/SoC/baseband混搭；proc PPid/UID与runtime身份可能不同。需按实际resolver优先级确认输出 | [属性](<../../qsign/internal/profile/runtime_controls.go#L94>)、[proc](<../../qsign/internal/profile/runtime_controls.go#L298>) |
| J13 | 输入法/USB/系统字符串 | D | IME包含nemu_vinput.nemu、plugin adb；USB=mtp,adb；HTTP agent、kernel、boot classpath也可与设备声明不一致 | [DTC配置](<../../qsign/internal/profile/runtime_failures.go#L372>)、[系统值](<../../qsign/internal/profile/mmkv_values.go#L129>) |
| J14 | 设备身份/传感器/屏幕/存储/网络 | D | AndroidID、IMEI相关环境、WiFi/MAC/OAID、Sensor/FONT摘要、固定network interfaces、density/fontDPI/storage、空Bluetooth/display，固定或确定性值可交叉核对 | [Dtc](<../../qsign/internal/jni/handlers_dtc.go#L17>)、[MMKV](<../../qsign/internal/profile/mmkv_values.go#L12>) |
| J15 | 包管理/服务/ContentProvider | D | getPackageUid/Gids异常策略、queryIntentServices空列表、acquireContentProviderClient恒nil；ServiceManager/IBinder只在allowlist不等于实现Binder服务 | [handler](<../../qsign/internal/jni/handlers_android_env.go#L32>) |
| J16 | Settings/File与宿主泄漏 | D | Settings android_id小写而Dtc可能原样；File相对路径使用宿主cwd，可能暴露非Android路径 | [File路径](<../../qsign/internal/jni/handlers_android_env.go#L135>) |
| J17 | MMKV状态与持久化 | D | save写global但多数get读profile；list/stopCheck noop；读写往返、重启/跨会话状态可不一致 | [Dtc状态](<../../qsign/internal/jni/handlers_dtc.go#L95>) |
| J18 | 未实现JNI API/未知属性处理 | D | nil/0/false或UnsupportedOperationException甚至宿主panic；注册handler不保证底层slot可达，例如static boolean覆盖需另核 | [fallback](<../../gonidbg/dvm/jni.go#L3>)、[unsupported](<../../qsign/internal/jni/jni.go#L453>) |
| J19 | 初始化和检测结果采集 | A/D | doSomething调用顺序影响位；memcpy/FEBound是结果观察出口，不等于具体检测器；固定hook偏移需按版本确认 | [捕获](<../../qsign/internal/runtime/detection_buffer_trace.go#L380>)、[提取](<../../qsign/internal/jni/detection.go#L43>) |

## 9.3.70 静态定位到的具体检查函数

以下地址来自 IDA 导出，未核验导出与运行时so的哈希一致性前，不直接换算成前述trace PC。C级条件分支说明代码具有检查逻辑，但不等于此次运行命中，更不代表已确定mask位置。

| ID | 地址/检查 | 静态事实 | 证据 |
|---|---|---|---|
| N01 | 0x382028 verified boot | XOR还原ro.boot.verifiedbootstate及green；flag7开启且属性读取成功、不包含green时调用sub_3822EC，传0x987E02D490DEADD9。是明确条件分支，未命名具体上报字段 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/382028.c#L39>) |
| N02 | 0x381CD0 模块异常扫描 | flag6门控，dl_iterate_phdr(sub_381594)及sub_3818F4；命中后调用sub_381DE8并传标记0x9068E2D490DEADD9 | [入口](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/381CD0.c#L24>) |
| N03 | 0x3818F4 maps扫描 | 读取maps，逐行处理.so和(deleted)后缀，过滤路径，异常时置标志并记录路径 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/3818F4.c#L47>) |
| N04 | 0x381178 路径合法性 | system/vendor/apex/product/odm/system_ext/dev/proc/linker白名单；解析data/data、data/user、data/app、data/app-lib；SDK参与规则 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/381178.c#L40>) |
| N05 | 0x3814F8 / 0x380F50 注入关键词 | 0x5A异或表解出frida、xposed、substrate、lsposed、gadget、edxposed、riru、ygisa、magisa；最后两词按实际解码保留，不能擅自改成zygisk/magisk | [过滤](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/3814F8.c#L15>)、[匹配](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/380F50.c#L27>)、[表](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/pointers.txt#L46039>) |
| N06 | 0x38108C 路径前缀匹配 | XOR0x5A还原/data/local/tmp/、/sdcard/、/storage/emulated/，参与.so路径判断 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/38108C.c#L18>)、[表](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/pointers.txt#L46024>) |
| N07 | 0x14804C 综合环境采集 | cmdline、CPU频率、SoC serial、/data/data、/system/lib、sh/libc内容以及多项ro.*属性；数据采集本身不全等于异常判定 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/14804C.c#L668>) |
| N08 | 0x14E280 root工具检查 | 遍历路径前缀access；14804C传入精确的su、busybox、magisk | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/14E280.c#L27>) |
| N09 | 0x36F620 mounts命令 / 0x36F2F8关键词 | 前者popen运行cat /proc/mounts管道grep magisk，仅确认返回缓冲区指针非空分支（并非输出字符串非空）；后者明确strcasestr(haystack,magisk)分支 | [命令](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/36F620.c#L35>)、[匹配](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/36F2F8.c#L28>) |
| N10 | 0x380B5C root包名表 | 0x735730表含Magisk、KernelSU、APatch、SuperSU、Superuser、KingRoot等；进入sub_372FAC解释器，具体内部判定未展开 | [入口](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/380B5C.c#L9>)、[字符串](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/strings.txt#L8630>) |
| N11 | 0x380DE0 mountinfo表 | 0x735758挂/proc/self/mountinfo等资源，经sub_372FAC；36F8FC/36F948传magisk。属于静态表引用，未解完整解释器路径 | [入口](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/380DE0.c#L9>) |
| N12 | 0x16A9C4 文件和地址归属 | 获取ApplicationInfo.nativeLibraryDir，调用16B360文件检测和16B9FC dladdr；日志含detection_libfekit_file.cpp，完整条件仍待梳理 | [入口](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/16A9C4.c#L95>)、[归属](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/16B9FC.c#L46>) |
| N13 | 0x16C5B0 ART/Java栈 | dladdr、SDK属性、Thread.currentThread/getStackTrace、StackTraceElement类名方法名；含parse_libart.cpp日志；兼容路径与检测用途需进一步区分 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/16C5B0.c#L75>) |
| N14 | 0x3AF988 libart/PrettyMethod | XOR字符串解出libart.so及PrettyMethod，再dl_iterate_phdr；回调3AFCE0间接控制流，具体判定未完整还原 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/3AF988.c#L59>) |
| N15 | 0x37F0AC libart名字 | strcmp(module_name,libart.so)参与分支；另外两处引用/system/lib64/libart.so | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/37F0AC.c#L9>) |
| N16 | 0x382968 mincore / 0x35FCAC auxv | 包装通过函数表注册；direct callers none不等于死代码 | [mincore](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/382968.c#L9>)、[auxv](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/35FCAC.c#L9>) |
| N17 | smaps、zygisk、lsposed等其他表项 | smaps仅字符串/指针；另一表有zygisk/lsposed明文。不能据此声称完整条件已经解出 | [smaps](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/strings.txt#L9829>)、[表](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/pointers.txt#L46493>) |
| N18 | 0x381618 maps/dladdr一致性 | SDK>=24分支比较dli_fbase及dli_fname与传入映射地址/路径；这是具体跨接口核对条件 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/381618.c#L45>) |
| N19 | 0x14E00C ELF架构检查 | 读取系统sh/libc的ELF头并检查magic和e_machine=183/40，具体可定位到文件内容检测 | [函数](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/14E00C.c#L25>) |
| N20 | 0x15F900等模块解析基础设施 | SDK分支切换模块查找策略，dl_iterate_phdr回调15E834匹配名字并解析动态段；不是每次解析都代表异常检测 | [入口](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/15F900.c#L32>)、[回调](<../../qsign/library/9.3.70/libfekit.so_export_for_ai/decompile/15E834.c#L48>) |

## 使用原则与验证缺口

1. 每条动态证据应记录版本/so哈希、操作、引擎、线程、native调用偏移、参数、返回值、写回内容、原始检测bytes。
2. 先确认调用可达，再做单变量对照，最后追到条件分支/位写入/上报字段，才能把C/D升级成A。
3. 不把普通runtime的FPCR、缓存维护、malloc、pthread调用自动当检测；不把getrandom/times的种子混合自动当阈值判定。
4. 不把14字节mask一致等同所有环境检测通过；null gate、崩溃、上报字段、签名内容可能独立变化。
5. 不把旧trace未命中当不存在：mincore已有静态包装和指针表证据；VDSO、JNI表读取、MRS寄存器读取也不会必然留下syscall记录。
6. syscall清单存在153名称错误；本审计仅记录，未修改运行时或既有trace。
